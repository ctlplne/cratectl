// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// MaxEmergencyAccess is the longest emergency credential.
const MaxEmergencyAccess = 4 * time.Hour

// EmergencyGrant is one exceptional access grant.
type EmergencyGrant struct {
	CredentialID string    `json:"credential_id"`
	Operator     string    `json:"operator"`
	Actor        string    `json:"actor"`
	Reason       string    `json:"reason"`
	ExpiresAt    time.Time `json:"expires_at"`
	CreatedAt    time.Time `json:"created_at"`
}

// ProvisionEmergency issues a short-lived tenant administrator credential for
// a named operator when normal sign-in is unavailable. It needs the database
// owner (explicit installation authority), an existing tenant, a reason and a
// deadline of at most four hours, and leaves a separate record the tenant's
// administrators can review as well as a journal event.
func ProvisionEmergency(ctx context.Context, dsn, tenant, operator, reason, token string, expires time.Time) (EmergencyGrant, error) {
	grant := EmergencyGrant{Operator: operator, Reason: reason, ExpiresAt: expires.UTC()}
	now := time.Now()
	if !Name.MatchString(tenant) || !Name.MatchString(operator) || len(reason) < 10 || len(reason) > 1024 || strings.IndexFunc(reason, unicode.IsControl) >= 0 ||
		!expires.After(now) || expires.After(now.Add(MaxEmergencyAccess)) {
		return grant, errors.New("name an existing tenant and an operator, give a reason of 10–1024 characters and an expiry within four hours")
	}
	grant.Actor = "emergency-" + operator
	if len(grant.Actor) > 63 {
		grant.Actor = grant.Actor[:63]
	}
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return grant, errors.New("database owner connection failed; check private configuration and database health")
	}
	defer c.Close(ctx)
	tx, release, err := ownerSchemaTx(ctx, c, true)
	if err != nil {
		return grant, err
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0)),set_config('cratectl.tenant',$1,true)`, tenant); err != nil {
		return grant, err
	}
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.tenants WHERE tenant=$1)`, tenant).Scan(&exists); err != nil {
		return grant, err
	}
	if !exists {
		return grant, errors.New("emergency access is only for an existing tenant")
	}
	description := "emergency: " + reason
	if len(description) > 256 {
		description = description[:256]
	}
	if err = tx.QueryRow(ctx, `INSERT INTO cratectl_private.tokens(hash,tenant,actor,role,expires_at,created_by,description) VALUES($1,$2,$3,'admin',$4,$5,$6) RETURNING id,created_at`,
		crypt.Digest([]byte(token)), tenant, grant.Actor, expires, "emergency:"+operator, description).Scan(&grant.CredentialID, &grant.CreatedAt); err != nil {
		return grant, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO cratectl.emergency_access(tenant,credential_id,operator,actor,reason,expires_at) VALUES($1,$2,$3,$4,$5,$6)`,
		tenant, grant.CredentialID, operator, grant.Actor, reason, expires); err != nil {
		return grant, err
	}
	event := map[string]any{"credential_id": grant.CredentialID, "operator": operator, "actor": grant.Actor, "reason": reason, "expires_at": grant.ExpiresAt}
	if err = appendEventIntent(ctx, tx, Identity{Tenant: tenant, Actor: "emergency:" + operator, Role: "admin"}, "identity.emergency_access", event, false); err != nil {
		return grant, err
	}
	// The tenant's notification endpoints are told in the same transaction
	// (ADR 0159); access is never granted without that intent recorded.
	if err = enqueueNotifications(ctx, tx, tenant, "identity.emergency_access", event); err != nil {
		return grant, err
	}
	return grant, tx.Commit(ctx)
}

// EmergencyGrants lists a tenant's emergency access grants, newest first;
// administrators only.
func (s *Store) EmergencyGrants(ctx context.Context, i Identity) ([]EmergencyGrant, error) {
	out := []EmergencyGrant{}
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT credential_id,operator,actor,reason,expires_at,created_at FROM cratectl.emergency_access ORDER BY created_at DESC LIMIT 1000`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (EmergencyGrant, error) {
			var g EmergencyGrant
			err := row.Scan(&g.CredentialID, &g.Operator, &g.Actor, &g.Reason, &g.ExpiresAt, &g.CreatedAt)
			return g, err
		})
		return err
	})
	return out, err
}
