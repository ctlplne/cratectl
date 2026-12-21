//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// A lockfile records selections and integrity, never a durable grant.
// Prepare it once, then retry it with the same identity and empty caches.
func frozenGroupCheck(t *testing.T, p *replicationPair, format, member string, prepare func(group, token string) func() error) {
	t.Helper()
	name := format + "-locked"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "group", Access: "restricted",
		Settings: store.RepositorySettings{Members: []string{member}}})
	actor := name + "-reader"
	token := provisionReader(t, p, actor)
	grant := func(read bool, key string) {
		t.Helper()
		w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/"+name+"/grants",
			map[string]any{"actor": actor, "read": read}, name+"-"+key)
		if w.Code != 200 {
			t.Fatal("change group grant", w.Code)
		}
	}
	grant(true, "grant")
	install := prepare(name, token)
	if err := install(); err != nil {
		t.Fatal("frozen install with a grant", err)
	}
	grant(false, "withdraw")
	if err := install(); err == nil {
		t.Fatal("frozen install ignored a revoked group grant")
	}
	grant(true, "restore")
	if err := install(); err != nil {
		t.Fatal("frozen install after grant restoration", err)
	}
	if err := store.Revoke(t.Context(), p.ownerDSN, token); err != nil {
		t.Fatal(err)
	}
	if err := install(); err == nil {
		t.Fatal("frozen install ignored a revoked credential")
	}
}

// pairDecide records the source administrator's decision on the bytes a
// path holds in one of the pair's source-tenant repositories. The digest is
// read from the store, so a denied path can be allowed again, and every
// decision carries its own idempotency key, so a repeated decision is
// applied rather than replayed.
func pairDecide(t *testing.T, p *replicationPair, repo, path, decision string) {
	t.Helper()
	ctx := context.Background()
	var digest string
	if err := p.s.DB.Tx(ctx, p.source, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&digest)
	}); err != nil {
		t.Fatal("decision target", repo, path, err)
	}
	key, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"path": path, "digest": digest, "decision": decision})
	if err != nil {
		t.Fatal(err)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, http.MethodPut, "/api/v1/repositories/"+repo+"/decisions", string(body), "Idempotency-Key", "cratectl-decide-"+key[:16])
	if w.Code != http.StatusOK {
		t.Fatal("decision", repo, path, decision, w.Code, w.Body.String())
	}
}
