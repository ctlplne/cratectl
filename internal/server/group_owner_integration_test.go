//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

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
