//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Two cratectld processes share one database. Of two deletions, two restores
// or a deletion and a hold that arrive together with the same expected
// revision, one takes effect, and both processes then agree. A deletion holds
// after both were killed, also in a group whose next member has the path, and
// a restore afterwards returns the exact bytes under their current decision.
func TestDeleteAndRestoreCompeteAcrossDaemonsAndRestarts(t *testing.T) {
	const tenant, neighbor, path = "lifecycle-process", "lifecycle-neighbor", "app/tool.bin"
	f := newReclaimProcesses(t, tenant)
	first := f.serve("cratectld-lifecycle-one")
	second, address := f.serveBeside("cratectld-lifecycle-two")
	nodes := []string{f.url(), address}
	provision := func(tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	writer, reader, stranger := provision(tenant, "publisher", "writer"), provision(tenant, "consumer", "reader"), provision(neighbor, "operator", "admin")
	client := f.client(20 * time.Second)
	var keys int
	var lock sync.Mutex
	send := func(node, token, method, target string, payload any) (int, []byte, error) {
		body, raw := []byte(nil), false
		if body, raw = payload.([]byte); !raw && payload != nil {
			body, _ = json.Marshal(payload)
		}
		request, err := http.NewRequest(method, node+target, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		lock.Lock()
		keys++
		request.Header.Set("Idempotency-Key", fmt.Sprintf("lifecycle-change-%d", keys))
		lock.Unlock()
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(request)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		out, err := io.ReadAll(response.Body)
		return response.StatusCode, out, err
	}
	must := func(want int, node, token, method, target string, payload any) []byte {
		t.Helper()
		code, out, err := send(node, token, method, target, payload)
		if err != nil || code != want {
			t.Fatal(method, target, code, want, err, string(out))
		}
		return out
	}
	const lifecycle = "/api/v1/repositories/files/artifacts/lifecycle"
	state := func(node string) (s store.ArtifactState) {
		t.Helper()
		if err := json.Unmarshal(must(200, node, writer, "GET", lifecycle+"?path="+url.QueryEscape(path), nil), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	content := bytes.Repeat([]byte("exact bytes\n"), 9000)
	change := func(action string, revision int64) map[string]any {
		return map[string]any{"path": path, "digest": crypt.Digest(content), "action": action, "expected_revision": revision, "reason": "competing " + action}
	}
	// compete sends one change to each process and returns the winner.
	compete := func(actions ...string) string {
		t.Helper()
		revision := state(f.url()).Revision
		var codes [2]int
		var failures [2]error
		begin, both := make(chan struct{}), sync.WaitGroup{}
		for i := range codes {
			both.Go(func() {
				<-begin
				codes[i], _, failures[i] = send(nodes[i], f.admin, "PUT", lifecycle, change(actions[i], revision))
			})
		}
		close(begin)
		both.Wait()
		winner := 0
		if codes[1] == 200 {
			winner = 1
		}
		if failures[0] != nil || failures[1] != nil || codes[winner] != 200 || codes[1-winner] != 409 {
			t.Fatal("competing", actions, codes, failures)
		}
		if a, b := state(nodes[0]), state(nodes[1]); a.Revision != revision+1 || a.Revision != b.Revision || a.Deleted != b.Deleted || a.Held != b.Held {
			t.Fatal("the processes disagree after", actions, a, b)
		}
		return actions[winner]
	}
	served := func(why string, node, target string) {
		t.Helper()
		if got := must(200, node, reader, "GET", target, nil); !bytes.Equal(got, content) {
			t.Fatal(why, "wrong bytes", len(got))
		}
	}

	for _, repo := range []store.Repository{{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}, {Name: "spare", Format: "generic", Mode: "hosted", Access: "tenant"},
		{Name: "all", Format: "generic", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"files", "spare"}}}} {
		must(201, f.url(), f.admin, "POST", "/api/v1/repositories", repo)
	}
	must(201, nodes[0], writer, "PUT", "/r/files/"+path, content)
	must(201, nodes[1], writer, "PUT", "/r/spare/"+path, []byte("another file at the same path"))

	outcomes := map[string]int{}
	for range 8 {
		compete("delete", "delete")
		for _, node := range nodes {
			must(404, node, reader, "GET", "/r/files/"+path, nil)
			if code, out, err := send(node, reader, "GET", "/r/all/"+path, nil); err != nil || code == 200 {
				t.Fatal("the group passed over a deleted path", code, err, string(out))
			}
		}
		compete("restore", "restore")
		for _, node := range nodes {
			served("after a restore", node, "/r/files/"+path)
			served("after a restore", node, "/r/all/"+path)
		}
		won := compete("delete", "hold")
		outcomes[won]++
		if won == "hold" {
			served("held", nodes[0], "/r/files/"+path)
			must(409, nodes[1], f.admin, "PUT", lifecycle, change("delete", state(f.url()).Revision))
			must(200, nodes[0], f.admin, "PUT", lifecycle, change("release_hold", state(f.url()).Revision))
		} else {
			must(200, nodes[1], f.admin, "PUT", lifecycle, change("restore", state(f.url()).Revision))
		}
	}
	t.Log("deletion against hold:", outcomes)

	// Only a current writer of this tenant may delete or restore.
	revision := state(f.url()).Revision
	must(403, nodes[1], reader, "PUT", lifecycle, change("delete", revision))
	must(404, nodes[1], stranger, "PUT", lifecycle, change("delete", revision))
	must(200, nodes[1], writer, "PUT", lifecycle, change("delete", revision))
	must(403, nodes[0], reader, "PUT", lifecycle, change("restore", revision+1))

	_, _ = first.Process.Kill(), second.Process.Kill()
	_, _ = first.Wait(), second.Wait()
	f.serve("cratectld-lifecycle-restarted")
	if s := state(f.url()); !s.Deleted || s.Revision != revision+1 {
		t.Fatal("the deletion after the restart", s)
	}
	must(404, f.url(), reader, "GET", "/r/files/"+path, nil)
	if code, _, err := send(f.url(), reader, "GET", "/r/all/"+path, nil); err != nil || code == 200 {
		t.Fatal("the group passed over a deleted path after the restart", code, err)
	}
	var listing struct {
		Credentials []store.Credential `json:"credentials"`
	}
	if err := json.Unmarshal(must(200, f.url(), f.admin, "GET", "/api/v1/credentials", nil), &listing); err != nil {
		t.Fatal(err)
	}
	for _, c := range listing.Credentials {
		if c.Actor == "publisher" {
			must(200, f.url(), f.admin, "POST", "/api/v1/credentials/"+c.ID+"/revoke", map[string]any{})
		}
	}
	must(401, f.url(), writer, "PUT", lifecycle, change("restore", revision+1))
	must(200, f.url(), f.admin, "PUT", lifecycle, change("restore", revision+1))
	served("after the restart and restore", f.url(), "/r/files/"+path)

	// A restore does not lift a denial.
	must(200, f.url(), f.admin, "PUT", "/api/v1/repositories/files/decisions", map[string]string{"path": path, "digest": crypt.Digest(content), "decision": "denied"})
	must(200, f.url(), f.admin, "PUT", lifecycle, change("delete", revision+2))
	must(200, f.url(), f.admin, "PUT", lifecycle, change("restore", revision+3))
	must(403, f.url(), reader, "GET", "/r/files/"+path, nil)
}
