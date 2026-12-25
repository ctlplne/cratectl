//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Two cratectld processes share one database. Six copies of one change with
// one key reach both at the same moment: it happens once, is journaled once
// and every copy gets the same answer. The answer is still there after both
// processes were killed. The key is refused for other bytes, and is free for
// another actor and another tenant.
func TestRepeatedChangesHappenOnceAcrossDaemonsAndRestarts(t *testing.T) {
	const tenant, neighbor = "repeat-process", "repeat-neighbor"
	f := newReclaimProcesses(t, tenant)
	first := f.serve("cratectld-repeat-one")
	second, address := f.serveBeside("cratectld-repeat-two")
	nodes := []string{f.url(), address}
	owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	admin := func(tenant, actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, actor, "admin", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	colleague, stranger := admin(tenant, "colleague"), admin(neighbor, "operator")
	client := f.client(20 * time.Second)
	send := func(node, token, method, path, key string, body []byte) (int, string, error) {
		request, err := http.NewRequest(method, node+path, bytes.NewReader(body))
		if err != nil {
			return 0, "", err
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		out, err := io.ReadAll(response.Body)
		return response.StatusCode, string(out), err
	}
	must := func(want int, node, token, method, path, key string, body []byte) string {
		t.Helper()
		code, out, err := send(node, token, method, path, key, body)
		if err != nil || code != want {
			t.Fatal(method, path, code, want, err, out)
		}
		return out
	}
	journaled := func(tenant string) (n int) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.events WHERE tenant=$1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// withoutToken drops the one field that only the first answer carries.
	withoutToken := func(body string) string {
		var fields map[string]any
		if json.Unmarshal([]byte(body), &fields) != nil {
			return body
		}
		delete(fields, "token")
		out, _ := json.Marshal(fields)
		return string(out)
	}

	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	digest := crypt.Digest([]byte("content"))
	changes := []struct{ name, method, path, body, other string }{
		{"create a repository", "POST", "/api/v1/repositories", `{"name":"files","format":"generic","mode":"hosted","access":"restricted"}`, `{"name":"other","format":"generic","mode":"hosted","access":"restricted"}`},
		{"grant access", "PUT", "/api/v1/repositories/files/grants", `{"actor":"robot","read":true,"write":false}`, `{"actor":"robot","read":true,"write":true}`},
		{"decide on content", "PUT", "/api/v1/repositories/files/decisions", `{"path":"a.txt","digest":"` + digest + `","decision":"denied"}`, `{"path":"a.txt","digest":"` + digest + `","decision":"allowed"}`},
		{"issue a credential", "POST", "/api/v1/credentials", `{"actor":"robot","role":"reader","expires_at":"` + expires + `","description":"build"}`, `{"actor":"robot","role":"writer","expires_at":"` + expires + `","description":"build"}`},
		{"end sessions", "POST", "/api/v1/credentials/sessions/revoke", `{}`, `{"source":"oidc"}`},
		{"label a repository", "PUT", "/api/v1/repositories/files/labels", `{"labels":{"team":"words"}}`, `{"labels":{"team":"other"}}`},
		{"record a release", "POST", "/api/v1/releases", `{"name":"app","version":"1.0","artifacts":[{"repository":"files","path":"b.txt"}]}`, `{"name":"app","version":"1.1","artifacts":[{"repository":"files","path":"b.txt"}]}`},
	}
	answers := make([]string, len(changes))
	for n, change := range changes {
		if change.name == "decide on content" {
			for file, content := range map[string]string{"a.txt": "content", "b.txt": "released"} {
				request, _ := http.NewRequest("PUT", f.url()+"/r/files/"+file, strings.NewReader(content))
				request.Header.Set("Authorization", "Bearer "+f.admin)
				response, err := client.Do(request)
				if err != nil || response.StatusCode != 201 {
					t.Fatal("publish", err)
				}
				response.Body.Close()
			}
		}
		key, before := fmt.Sprintf("repeated-change-%d", n), journaled(tenant)
		var codes [6]int
		var bodies [6]string
		var failures [6]error
		begin, all := make(chan struct{}), sync.WaitGroup{}
		for i := range codes {
			all.Go(func() {
				<-begin
				codes[i], bodies[i], failures[i] = send(nodes[i%2], f.admin, change.method, change.path, key, []byte(change.body))
			})
		}
		close(begin)
		all.Wait()
		tokens := 0
		for i := range codes {
			if failures[i] != nil || codes[i] != codes[0] || codes[i] >= 300 || withoutToken(bodies[i]) != withoutToken(bodies[0]) {
				t.Fatal(change.name, "copies disagree", codes, failures)
			}
			var issued struct{ Token string }
			if json.Unmarshal([]byte(bodies[i]), &issued) == nil && issued.Token != "" {
				tokens++
			}
		}
		if want := map[bool]int{true: 1}[change.name == "issue a credential"]; tokens != want {
			t.Fatal(change.name, "tokens shown", tokens, want)
		}
		if after := journaled(tenant); after != before+1 {
			t.Fatal(change.name, "journal records", after-before)
		}
		answers[n] = withoutToken(bodies[0])
	}

	_, _ = first.Process.Kill(), second.Process.Kill()
	_, _ = first.Wait(), second.Wait()
	f.serve("cratectld-repeat-restarted")
	before := journaled(tenant)
	for n, change := range changes {
		key := fmt.Sprintf("repeated-change-%d", n)
		_, out, err := send(f.url(), f.admin, change.method, change.path, key, []byte(change.body))
		if err != nil || withoutToken(out) != answers[n] {
			t.Fatal(change.name, "answer after the restart", err)
		}
		must(409, f.url(), f.admin, change.method, change.path, key, []byte(change.other))
	}
	if after := journaled(tenant); after != before {
		t.Fatal("repeats after the restart changed the journal", after-before)
	}
	// The same key belongs to each actor and each tenant separately.
	must(200, f.url(), colleague, "PUT", changes[1].path, "repeated-change-1", []byte(changes[1].other))
	must(201, f.url(), stranger, "POST", changes[0].path, "repeated-change-0", []byte(changes[0].body))
	if after := journaled(tenant); after != before+1 {
		t.Fatal("another actor's change", after-before)
	}
}
