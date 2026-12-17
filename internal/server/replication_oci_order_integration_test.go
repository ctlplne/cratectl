//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// A replication feed lists entries in path order, and manifest paths sort by
// digest, so an index can precede the manifests it names. By pull and by
// push the index waits for its children and the pass completes with all
// three; a source denial of a child its live index still names withdraws
// the child at the replica rather than failing the pass.
func TestReplicationOrdersOCIIndexesAfterTheirChildren(t *testing.T) {
	for _, mode := range []string{"pull", "push", "ingest"} {
		t.Run(mode, func(t *testing.T) {
			p, done := newReplicationPair(t, "oci-order-"+mode)
			defer done()
			p.pushMode = mode != "pull"
			const repo = "ordered"
			p.replicaRepositories(repo, "oci")
			put := func(tag, body string) {
				t.Helper()
				r := httptest.NewRequest("PUT", "/v2/"+repo+"/app/manifests/"+tag, strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+p.sourceOwner)
				r.Header.Set("Content-Type", testOCIIndex)
				w := httptest.NewRecorder()
				p.s.ServeHTTP(w, r)
				if w.Code != 201 {
					t.Fatal("publish", tag, w.Code, w.Body.String())
				}
			}
			get := func(token, ref string) (int, string) {
				r := httptest.NewRequest("GET", "/v2/"+repo+"/app/manifests/"+ref, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				r.Header.Set("Accept", testOCIIndex)
				w := httptest.NewRecorder()
				p.rs.ServeHTTP(w, r)
				return w.Code, w.Body.String()
			}
			index := func(manifests, label string) string {
				return `{"schemaVersion":2,"mediaType":"` + testOCIIndex + `","manifests":[` + manifests + `],"annotations":{"label":"` + label + `"}}`
			}
			// Children whose digests sort high, and a parent naming both whose
			// digest sorts before either.
			child := func(name string) string {
				for n := 0; ; n++ {
					if body := index("", name+"-"+strconv.Itoa(n)); crypt.Digest([]byte(body))[0] == 'f' {
						return body
					}
				}
			}
			a, b := child("a"), child("b")
			descriptor := func(body string) string {
				return `{"mediaType":"` + testOCIIndex + `","digest":"sha256:` + crypt.Digest([]byte(body)) + `","size":` + strconv.Itoa(len(body)) + `}`
			}
			var parent string
			for n := 0; ; n++ {
				parent = index(descriptor(a)+","+descriptor(b), "parent-"+strconv.Itoa(n))
				if crypt.Digest([]byte(parent)) < crypt.Digest([]byte(a)) && crypt.Digest([]byte(parent)) < crypt.Digest([]byte(b)) {
					break
				}
			}
			put("a", a)
			put("b", b)
			put("multi", parent)
			if mode == "ingest" {
				// A push source that uploads the index before its children:
				// the replica defers it and applies it when the page advances.
				ingest := func(in replicationIngestRequest) replicationIngestResponse {
					t.Helper()
					raw, _ := json.Marshal(in)
					w := mavenHTTP(t, p.rs, p.replicaAdmin, "POST", "/api/v1/repositories/"+repo+"/replication/ingest", string(raw))
					var out replicationIngestResponse
					if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
						t.Fatal("ingest", w.Code, w.Body.String())
					}
					return out
				}
				entries, _, err := p.s.DB.ReplicationEntries(context.Background(), p.source, repo, "", store.ReplicationPageLimit)
				if err != nil || len(entries) != 3 {
					t.Fatal("source entries", len(entries), err)
				}
				begun := ingest(replicationIngestRequest{Begin: true})
				if page := ingest(replicationIngestRequest{Token: begun.Token, Source: p.s.replicationIdentity(p.source.Tenant, repo), Entries: entries}); len(page.Need) != 3 {
					t.Fatal("page", page)
				}
				for _, body := range []string{parent, a, b} {
					w := nugetHTTP(t, p.rs, p.replicaAdmin, "PUT", "/api/v1/repositories/"+repo+"/replication/ingest/content?token="+begun.Token+"&path=app/manifests/sha256:"+crypt.Digest([]byte(body)), []byte(body), "application/octet-stream")
					want := "copied"
					if body == parent {
						want = "deferred"
					}
					if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
						t.Fatal("content", want, w.Code, w.Body.String())
					}
				}
				if advanced := ingest(replicationIngestRequest{Token: begun.Token, Advance: true}); !advanced.Complete || advanced.Outcomes["copied"] != 1 || advanced.Outcomes["deferred"] != 0 {
					t.Fatal("advance", advanced)
				}
				ingest(replicationIngestRequest{Token: begun.Token, End: true})
				if code, body := get(p.replicaReader, "sha256:"+crypt.Digest([]byte(parent))); code != 200 || body != parent {
					t.Fatal("the index at the replica", code, body)
				}
				return
			}
			if got := p.sync(repo); got["copied"] != 3 || got["deferred"] != 0 {
				t.Fatal("first pass", got)
			}
			if code, body := get(p.replicaReader, "multi"); code != 200 || body != parent {
				t.Fatal("the index at the replica", code, body)
			}
			p.deny(repo, "app/manifests/sha256:"+crypt.Digest([]byte(a)), crypt.Digest([]byte(a)))
			if got := p.sync(repo); got["withdrawn"] != 1 {
				t.Fatal("denial pass", got)
			}
			if code, _ := get(p.replicaReader, "sha256:"+crypt.Digest([]byte(a))); code == 200 {
				t.Fatal("the replica serves a child its source denied")
			}
			if code, body := get(p.replicaReader, "sha256:"+crypt.Digest([]byte(b))); code != 200 || body != b {
				t.Fatal("the replica lost the other child", code)
			}
		})
	}
}
