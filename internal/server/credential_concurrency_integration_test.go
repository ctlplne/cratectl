//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Two servers share one database. Of several rotations of one credential, one
// wins and leaves one successor; repeating one rotation at the same time
// returns one token once. Two administrators who retire each other at the same
// moment leave one of them.
func TestCredentialChangesAtTheSameMomentAcrossServers(t *testing.T) {
	p, done := newReplicationPair(t, "credential-race")
	defer done()
	db, err := store.Open(t.Context(), p.s.DB.Pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	servers := []*Server{p.s, New(db, p.s.Blobs, "")}
	owner, err := pgx.Connect(t.Context(), p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	credentialOf := func(actor string) (id string) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), `SELECT id FROM cratectl_private.tokens WHERE tenant=$1 AND actor=$2`, p.source.Tenant, actor).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	active := func(condition, value string) (n int) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM cratectl_private.tokens WHERE tenant=$1 AND NOT revoked AND expires_at>clock_timestamp() AND `+condition+`=$2`, p.source.Tenant, value).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	provision := func(actor, role string) (token, id string) {
		t.Helper()
		if token, err = crypt.Token(); err != nil {
			t.Fatal(err)
		}
		if err = store.Provision(t.Context(), p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token, credentialOf(actor)
	}
	// together starts every call at the same moment, alternating servers.
	together := func(n int, call func(s *Server, n int) *httptest.ResponseRecorder) []*httptest.ResponseRecorder {
		out, start, wait := make([]*httptest.ResponseRecorder, n), make(chan struct{}), sync.WaitGroup{}
		for i := range n {
			wait.Go(func() {
				<-start
				out[i] = call(servers[i%2], i)
			})
		}
		close(start)
		wait.Wait()
		return out
	}
	works := func(token string) bool {
		t.Helper()
		return mavenHTTP(t, p.s, token, "GET", "/api/v1/session", "").Code == 200
	}
	body := fmt.Sprintf(`{"expires_at":%q,"grace_seconds":0}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	for _, same := range []bool{false, true} {
		old, id := provision(fmt.Sprintf("robot-%t", same), "reader")
		won, tokens := 0, map[string]bool{}
		for _, w := range together(8, func(s *Server, n int) *httptest.ResponseRecorder {
			key := "rotate-together"
			if !same {
				key = fmt.Sprintf("rotate-together-%d", n)
			}
			return mavenHTTP(t, s, p.sourceOwner, "POST", "/api/v1/credentials/"+id+"/rotate", body, "Idempotency-Key", key)
		}) {
			var got struct{ Token string }
			switch {
			case w.Code == 201 && json.Unmarshal(w.Body.Bytes(), &got) == nil:
				won++
				if got.Token != "" {
					tokens[got.Token] = true
				}
			case w.Code != 404 && w.Code != 409:
				t.Error("rotation", same, w.Code)
			}
		}
		if len(tokens) != 1 || !same && won != 1 || works(old) {
			t.Fatal("rotations together", same, won, len(tokens))
		}
		for token := range tokens {
			if !works(token) {
				t.Fatal("the successor does not work")
			}
		}
		if n := active("actor", fmt.Sprintf("robot-%t", same)); n != 1 {
			t.Fatal("active successors", same, n)
		}
	}
	// Leave only two administrators, who then retire each other. The operator
	// provisions the next pair, as after a lost administrator.
	soleID := credentialOf(p.source.Actor)
	for round := range 20 {
		a, idA := provision(fmt.Sprintf("alice-%d", round), "admin")
		b, idB := provision(fmt.Sprintf("bob-%d", round), "admin")
		if w := mavenHTTP(t, p.s, a, "POST", "/api/v1/credentials/"+soleID+"/revoke", "{}", "Idempotency-Key", "retire-previous"); w.Code != 200 {
			t.Fatal("retire the previous administrator", round, w.Code, w.Body.String())
		}
		if n := active("role", "admin"); n != 2 {
			t.Fatal("administrators before the round", round, n)
		}
		together(2, func(s *Server, n int) *httptest.ResponseRecorder {
			token, target := a, idB
			if n == 1 {
				token, target = b, idA
			}
			return mavenHTTP(t, s, token, "POST", "/api/v1/credentials/"+target+"/revoke", "{}", "Idempotency-Key", "retire-each-other")
		})
		if n := active("role", "admin"); n != 1 || works(a) == works(b) {
			t.Fatal("administrators after retiring each other", round, n)
		}
		if soleID = idA; works(b) {
			soleID = idB
		}
	}
}
