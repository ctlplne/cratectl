// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Passkey is a registered WebAuthn credential (ADR 0143). Signing in with
// it issues a credential for its actor with the role the registering
// credential had.
type Passkey struct {
	ID                string     `json:"id"`
	Actor             string     `json:"actor"`
	Role              string     `json:"role"`
	Label             string     `json:"label"`
	Algorithm         int64      `json:"algorithm"`
	MaxSessionSeconds int        `json:"max_session_seconds"`
	CreatedAt         time.Time  `json:"created_at"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
}

const maxPasskeysPerActor = 16

// RegisterPasskey stores a verified passkey for the caller's own actor.
func (s *Store) RegisterPasskey(ctx context.Context, i Identity, p Passkey, key []byte, signCount uint32) (Passkey, error) {
	if i.Role != "reader" && i.Role != "writer" && i.Role != "admin" {
		return p, ErrDenied
	}
	if p.MaxSessionSeconds == 0 {
		p.MaxSessionSeconds = 28800
	}
	if p.MaxSessionSeconds < 300 || p.MaxSessionSeconds > 43200 || len(p.Label) > 128 || !printable(p.Label, 128) || len(key) > 2048 {
		return p, ErrConflict
	}
	p.Actor, p.Role = i.Actor, i.Role
	_, err := s.Mutate(ctx, i, "", "", "identity.passkey.registered", func(tx pgx.Tx) (any, int, error) {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.passkeys WHERE actor=$1`, i.Actor).Scan(&n); err != nil {
			return nil, 0, err
		}
		if n >= maxPasskeysPerActor {
			return nil, 0, ErrConflict
		}
		tag, err := tx.Exec(ctx, `INSERT INTO cratectl.passkeys(tenant,id,actor,role,label,public_key,algorithm,sign_count,max_session_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`,
			i.Tenant, p.ID, p.Actor, p.Role, p.Label, key, p.Algorithm, int64(signCount), p.MaxSessionSeconds)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, ErrConflict
		}
		if err := tx.QueryRow(ctx, `SELECT created_at FROM cratectl.passkeys WHERE id=$1`, p.ID).Scan(&p.CreatedAt); err != nil {
			return nil, 0, err
		}
		return answered{map[string]any{"id": p.ID, "actor": p.Actor, "role": p.Role, "label": p.Label}, p}, 201, nil
	})
	return p, err
}

// Passkeys lists the caller's passkeys, or every actor's for administrators,
// that follow after, and whether more do.
func (s *Store) Passkeys(ctx context.Context, i Identity, after Passkey, limit int) ([]Passkey, bool, error) {
	out := []Passkey{}
	if i.Role != "reader" && i.Role != "writer" && i.Role != "admin" {
		return out, false, ErrDenied
	}
	if limit < 1 || limit > 1000 {
		return out, false, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,actor,role,label,algorithm,max_session_seconds,created_at,last_used_at FROM cratectl.passkeys WHERE ($1 OR actor=$2) AND ($3='' OR (actor,created_at,id)>($3,$4,$5)) ORDER BY actor,created_at,id LIMIT $6`,
			i.Role == "admin", i.Actor, after.Actor, after.CreatedAt, after.ID, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Passkey
			if err := rows.Scan(&p.ID, &p.Actor, &p.Role, &p.Label, &p.Algorithm, &p.MaxSessionSeconds, &p.CreatedAt, &p.LastUsedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if len(out) > limit {
		return out[:limit], true, err
	}
	return out, false, err
}

// DeletePasskey removes one of the caller's passkeys; administrators may
// remove any.
func (s *Store) DeletePasskey(ctx context.Context, i Identity, id string) error {
	if i.Role != "reader" && i.Role != "writer" && i.Role != "admin" {
		return ErrDenied
	}
	_, err := s.Mutate(ctx, i, "", "", "identity.passkey.removed", func(tx pgx.Tx) (any, int, error) {
		tag, err := tx.Exec(ctx, `DELETE FROM cratectl.passkeys WHERE id=$1 AND ($2 OR actor=$3)`, id, i.Role == "admin", i.Actor)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() != 1 {
			return nil, 0, ErrNotFound
		}
		return answered{map[string]any{"id": id}, map[string]any{"id": id, "removed": true}}, 200, nil
	})
	return err
}

// PasskeyKey reads a passkey's stored key for sign-in, without a
// credential.
func (s *Store) PasskeyKey(ctx context.Context, tenant, id string) ([]byte, error) {
	var key []byte
	if !tenantPattern.MatchString(tenant) {
		return nil, ErrNotFound
	}
	err := s.Tx(ctx, Identity{Tenant: tenant, Actor: "passkey-sign-in"}, false, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT public_key FROM cratectl.passkeys WHERE id=$1`, id).Scan(&key)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return key, err
}

// PasskeySession is a credential issued by passkey sign-in.
type PasskeySession struct {
	Token     string    `json:"token"`
	Actor     string    `json:"actor"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IssuePasskeySession issues a credential for a passkey whose assertion the
// caller verified. The authenticator's counter must advance, and a
// SCIM-provisioned account must still grant the role.
func (s *Store) IssuePasskeySession(ctx context.Context, tenant, id string, signCount uint32) (PasskeySession, error) {
	var out PasskeySession
	issued, err := crypt.Token()
	if err != nil {
		return out, err
	}
	i := Identity{Tenant: tenant, Actor: "passkey-sign-in"}
	_, err = s.mutateIntent(ctx, i, "", "", "identity.signed_in", false, func(tx pgx.Tx) (any, int, error) {
		var seconds int
		if err := tx.QueryRow(ctx, `SELECT max_session_seconds FROM cratectl.passkeys WHERE id=$1`, id).Scan(&seconds); err != nil {
			return nil, 0, ErrUnauthenticated
		}
		expires := time.Now().Add(time.Duration(seconds)*time.Second - time.Second)
		if err := tx.QueryRow(ctx, `SELECT actor,role,expires_at FROM cratectl.passkey_session_issue($1,$2,$3,$4,$5,$6)`, tenant, id, int64(signCount), crypt.Digest([]byte(issued)), expires, "passkey "+id[:min(len(id), 32)]).
			Scan(&out.Actor, &out.Role, &out.ExpiresAt); err != nil {
			return nil, 0, ErrUnauthenticated
		}
		if granted, err := scimAccountRole(ctx, tx, out.Actor); err != nil {
			return nil, 0, err
		} else if granted != "" && scimRanks[out.Role] > scimRanks[granted] {
			return nil, 0, ErrUnauthenticated
		}
		return map[string]any{"actor": out.Actor, "role": out.Role, "passkey": id, "user_verified": true, "expires_at": out.ExpiresAt.UTC()}, 201, nil
	})
	if err != nil {
		return PasskeySession{}, err
	}
	out.Token = issued
	return out, nil
}

// SpendSignInChallenge records a sign-in challenge's hash until it
// expires; false when it was already spent on any node.
func (s *Store) SpendSignInChallenge(ctx context.Context, tenant, challengeHash string, expires time.Time) (bool, error) {
	spent := false
	err := s.Tx(ctx, Identity{Tenant: tenant, Actor: "sign-in"}, true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT cratectl.spend_sign_in_challenge($1,$2,$3)`, tenant, challengeHash, expires).Scan(&spent)
	})
	return spent, err
}
