//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// lateBody runs a step when the server first reads the request body, after
// it admitted the request's headers.
type lateBody struct {
	io.Reader
	step func()
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.step != nil {
		step := b.step
		b.step = nil
		step()
	}
	return b.Reader.Read(p)
}

// An owner who is removed while the body of its request is still on the way
// changes nothing: neither a grant for itself nor the review policy.
func TestOwnerRemovedDuringItsRequestChangesNothing(t *testing.T) {
	s, d, admin, i := schemaServer(t)
	mavenRepositories(t, s, i, store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted", RequireReview: true})
	owner := grantActor(t, d.OwnerDSN, i.Tenant, "vault-owner", "writer")
	for n, change := range []struct{ path, body string }{
		{"grants", `{"actor":"vault-owner","read":true,"write":true}`},
		{"policy", `{"require_review":false}`},
	} {
		if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/owners", `{"owners":["vault-owner"]}`); w.Code != 200 {
			t.Fatal("name an owner", w.Code, w.Body.String())
		}
		r := httptest.NewRequest("PUT", "/api/v1/repositories/vault/"+change.path, &lateBody{strings.NewReader(change.body), func() {
			if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/owners", `{"owners":[]}`); w.Code != 200 {
				t.Error("remove the owner", w.Code, w.Body.String())
			}
		}})
		r.Header.Set("Authorization", "Bearer "+owner)
		r.Header.Set("Idempotency-Key", fmt.Sprintf("late-change-%d", n))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Error("a former owner's change", change.path, w.Code, w.Body.String())
		}
	}
	if w := mavenHTTP(t, s, owner, "PUT", "/r/vault/late.txt", "late\n"); w.Code/100 == 2 {
		t.Error("a former owner gave itself write access", w.Code)
	}
	var policy struct {
		Review bool `json:"require_review"`
	}
	w := mavenHTTP(t, s, admin, "GET", "/api/v1/repositories/vault", "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &policy) != nil || !policy.Review {
		t.Error("a former owner lifted the review policy", w.Code, w.Body.String())
	}
	// While it owns the repository, the same requests pass.
	if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/owners", `{"owners":["vault-owner"]}`); w.Code != 200 {
		t.Fatal("name the owner again", w.Code)
	}
	if w := mavenHTTP(t, s, owner, "PUT", "/api/v1/repositories/vault/grants", `{"actor":"vault-owner","read":true,"write":true}`, "Idempotency-Key", "owner-change"); w.Code != 200 {
		t.Fatal("an owner's change", w.Code, w.Body.String())
	}
	// Owners and owner teams change together or not at all.
	teams, _ := json.Marshal(map[string]any{"owners": []string{}, "teams": slices.Repeat([]string{"platform"}, store.MaxOwners+1)})
	if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/owners", string(teams)); w.Code/100 != 4 {
		t.Fatal("too many owner teams", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, s, admin, "GET", "/api/v1/repositories/vault/owners", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"vault-owner"`) {
		t.Fatal("a refused change removed the owner", w.Code, w.Body.String())
	}
	// Repeating it after losing ownership does not replay the answer.
	if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/owners", `{"owners":[]}`); w.Code != 200 {
		t.Fatal("remove the owner again", w.Code)
	}
	if w := mavenHTTP(t, s, owner, "PUT", "/api/v1/repositories/vault/grants", `{"actor":"vault-owner","read":true,"write":true}`, "Idempotency-Key", "owner-change"); w.Code != 403 {
		t.Fatal("a former owner's repeated change", w.Code, w.Body.String())
	}
}

func grantActor(t *testing.T, dsn, tenant, actor, role string) string {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(t.Context(), dsn, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	issueToken(t, token)
	return token
}

// Two servers share one database. Administrators replace one actor's path
// selectors and grant at the same moment through both. What remains is one
// submitted set, never a mixture, and it is the one the journal records last;
// access follows it. A writer that publishes while its grant is withdrawn
// publishes nothing the journal places after the withdrawal.
func TestCompetingGrantChangesAcrossServers(t *testing.T) {
	s, d, admin, i := schemaServer(t)
	db, err := store.Open(t.Context(), d.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	servers := []*Server{s, New(db, s.Blobs, "")}
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	mavenRepositories(t, s, i, store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted"})
	const contenders = 8
	for n := range contenders {
		mavenPut(t, s, admin, "vault", fmt.Sprintf("team-%d/a.txt", n), "a\n")
		mavenPut(t, s, admin, "vault", fmt.Sprintf("team-%d/b.txt", n), "b\n")
	}
	reader := grantActor(t, d.OwnerDSN, i.Tenant, "chosen", "reader")
	writer := grantActor(t, d.OwnerDSN, i.Tenant, "publisher", "writer")
	type event struct {
		sequence int64
		kind     string
		data     json.RawMessage
	}
	journal := func(after int64) (out []event) {
		t.Helper()
		rows, err := owner.Query(t.Context(), `SELECT sequence,payload::json->>'kind',(payload::json->'data')::text FROM cratectl.events WHERE tenant=$1 AND sequence>$2 ORDER BY sequence`, i.Tenant, after)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var e event
			var data string
			if err = rows.Scan(&e.sequence, &e.kind, &data); err != nil {
				t.Fatal(err)
			}
			e.data = json.RawMessage(data)
			out = append(out, e)
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
		return out
	}
	last := func() int64 {
		all := journal(0)
		return all[len(all)-1].sequence
	}
	together := func(n int, call func(s *Server, n int)) {
		start, wait := make(chan struct{}), sync.WaitGroup{}
		for i := range n {
			wait.Go(func() {
				<-start
				call(servers[i%2], i)
			})
		}
		close(start)
		wait.Wait()
	}

	for round := range 10 {
		before := last()
		together(contenders, func(s *Server, n int) {
			body := fmt.Sprintf(`{"actor":"chosen","selectors":[{"selector":"team-%d/a.txt","write":false},{"selector":"team-%d/b.txt","write":false}]}`, n, n)
			if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/selectors", body); w.Code != 200 {
				t.Error("replace selectors", round, n, w.Code, w.Body.String())
			}
		})
		changes := journal(before)
		if len(changes) != contenders {
			t.Fatal("journaled replacements", round, len(changes))
		}
		var recorded, stored struct{ Selectors []store.PathSelector }
		if json.Unmarshal(changes[contenders-1].data, &recorded) != nil || len(recorded.Selectors) != 2 {
			t.Fatal("last replacement", string(changes[contenders-1].data))
		}
		if w := mavenHTTP(t, servers[round%2], admin, "GET", "/api/v1/repositories/vault/selectors?actor=chosen", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &stored) != nil || !slices.Equal(stored.Selectors, recorded.Selectors) {
			t.Fatal("the selectors are not the last replacement", round, stored, recorded)
		}
		for n := range contenders {
			for _, file := range []string{"a", "b"} {
				path := fmt.Sprintf("team-%d/%s.txt", n, file)
				w := mavenHTTP(t, servers[n%2], reader, "GET", "/r/vault/"+path, "")
				if chosen := slices.Contains(recorded.Selectors, store.PathSelector{Selector: path}); chosen != (w.Code == 200) || !chosen && w.Code != 403 && w.Code != 404 {
					t.Fatal("access does not follow the last replacement", round, path, chosen, w.Code)
				}
			}
		}
	}

	grant := func(s *Server, key string, read, write bool) int {
		return mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/vault/grants", fmt.Sprintf(`{"actor":"publisher","read":%t,"write":%t}`, read, write), "Idempotency-Key", key).Code
	}
	refused, published := 0, 0
	for round := range 15 {
		if code := grant(s, fmt.Sprintf("open-%d-round", round), true, true); code != 200 {
			t.Fatal("grant", code)
		}
		before := last()
		var count sync.Mutex
		landed := make(chan struct{}, 3*contenders)
		together(contenders+1, func(s *Server, n int) {
			if n == contenders {
				// Some publications land first, more in later rounds.
				for range 1 + round%contenders {
					select {
					case <-landed:
					case <-time.After(20 * time.Second):
						t.Error("no publication landed before the withdrawal", round)
					}
				}
				if code := grant(s, fmt.Sprintf("close-%d-round", round), false, false); code != 200 {
					t.Error("withdraw", code)
				}
				return
			}
			for k := range 3 {
				w := mavenHTTP(t, s, writer, "PUT", fmt.Sprintf("/r/vault/round-%d/%d-%d.txt", round, n, k), "published\n")
				count.Lock()
				switch w.Code {
				case 201:
					published++
					landed <- struct{}{}
				case 403, 404:
					refused++
				default:
					t.Error("publish during the withdrawal", w.Code, w.Body.String())
				}
				count.Unlock()
			}
		})
		withdrawn := false
		for _, e := range journal(before) {
			switch {
			case e.kind == "repository.grant.changed":
				withdrawn = true
			case e.kind == "artifact.published" && withdrawn:
				t.Fatal("published after the withdrawal", round, string(e.data))
			}
		}
		if !withdrawn {
			t.Fatal("the withdrawal is not journaled", round)
		}
	}
	if refused == 0 || published == 0 {
		t.Fatal("the withdrawals never met a publication", published, refused)
	}
	t.Log("published", published, "refused", refused)

	// Grant and withdrawal together: the journal's last word is in force.
	for round := range 10 {
		before := last()
		together(contenders, func(s *Server, n int) {
			if code := grant(s, fmt.Sprintf("contest-%d-%d", round, n), n%4 < 2, n%4 < 2); code != 200 {
				t.Error("contested grant", code)
			}
		})
		changes := journal(before)
		var final struct{ Write bool }
		if len(changes) != contenders || json.Unmarshal(changes[contenders-1].data, &final) != nil {
			t.Fatal("journaled grants", round, len(changes))
		}
		w := mavenHTTP(t, servers[round%2], writer, "PUT", fmt.Sprintf("/r/vault/contest-%d.txt", round), "contest\n")
		if final.Write != (w.Code == 201) {
			t.Fatal("access does not follow the last grant", round, final.Write, w.Code)
		}
	}
}
