// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Credential administration (ADR 0092).
const (
	CredentialMaxLifetime = 400 * 24 * time.Hour
	CredentialMaxGrace    = 24 * time.Hour
	credentialPage        = 1000
)

var (
	// ErrCredentialInput rejects an invalid actor, role, expiry,
	// description, grace or page cursor.
	ErrCredentialInput = errors.New("invalid credential request")
	// ErrCredentialProtected refuses revoking the last active admin
	// credential, or the caller's own credential at once.
	ErrCredentialProtected = errors.New("credential revocation would lock the tenant out")
	// ErrCredentialAccount refuses a credential above the role a
	// SCIM-provisioned account's state and groups grant.
	ErrCredentialAccount = errors.New("the provisioned account does not grant that role")
)

// Credential describes one service credential. It never carries the token
// or its hash.
type Credential struct {
	ID          string     `json:"id"`
	Actor       string     `json:"actor"`
	Role        string     `json:"role"`
	Description string     `json:"description"`
	Created     *time.Time `json:"created_at"`
	CreatedBy   *string    `json:"created_by"`
	Expires     time.Time  `json:"expires_at"`
	Revoked     bool       `json:"revoked"`
	RevokedAt   *time.Time `json:"revoked_at"`
	RevokedBy   *string    `json:"revoked_by"`
}

// CredentialRequest issues a credential.
type CredentialRequest struct {
	Actor       string    `json:"actor"`
	Role        string    `json:"role"`
	Expires     time.Time `json:"expires_at"`
	Description string    `json:"description"`
}

// Validate checks a request against the database's own limits so callers
// get a precise error before a transaction.
func (r CredentialRequest) Validate(now time.Time) error {
	if !Name.MatchString(r.Actor) || r.Role != "reader" && r.Role != "writer" && r.Role != "admin" && r.Role != "provisioner" ||
		!r.Expires.After(now) || r.Expires.After(now.Add(CredentialMaxLifetime)) || !credentialText(r.Description) {
		return ErrCredentialInput
	}
	return nil
}

func credentialText(s string) bool {
	if len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ValidCredentialID matches a credential's public ID.
func ValidCredentialID(id string) bool {
	if len(id) != 36 || !strings.HasPrefix(id, "ctk_") {
		return false
	}
	for _, c := range id[4:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func credentialError(e error) error {
	var pg *pgconn.PgError
	if errors.As(e, &pg) {
		switch pg.Code {
		case "42501":
			return ErrDenied
		case "22023":
			return ErrCredentialInput
		case "55000":
			return ErrCredentialProtected
		case "23505":
			return ErrConflict
		}
	}
	return e
}

// Credentials lists the tenant's credentials after a credential ID, ordered
// by ID, with the ID to continue from when more remain.
func (s *Store) Credentials(ctx context.Context, i Identity, after string, limit int) ([]Credential, string, error) {
	if i.Role != "admin" {
		return nil, "", ErrDenied
	}
	if after != "" && !ValidCredentialID(after) || limit < 1 || limit > credentialPage {
		return nil, "", ErrCredentialInput
	}
	var out []Credential
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, e := tx.Query(ctx, `SELECT id,actor,role,description,created_at,created_by,expires_at,revoked,revoked_at,revoked_by
FROM cratectl.credentials_list($1,$2,$3)`, i.CredentialHash, after, limit+1)
		if e != nil {
			return e
		}
		out, e = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Credential, error) {
			var c Credential
			e := row.Scan(&c.ID, &c.Actor, &c.Role, &c.Description, &c.Created, &c.CreatedBy, &c.Expires, &c.Revoked, &c.RevokedAt, &c.RevokedBy)
			return c, e
		})
		return e
	})
	if e != nil {
		return nil, "", credentialError(e)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	return out, next, nil
}

// IssueCredential issues a credential and returns its token once. The
// journal and the replay record hold only its metadata.
func (s *Store) IssueCredential(ctx context.Context, i Identity, key, fingerprint string, r CredentialRequest) (Result, string, error) {
	if i.Role != "admin" {
		return Result{}, "", ErrDenied
	}
	if e := r.Validate(time.Now()); e != nil {
		return Result{}, "", e
	}
	token, e := crypt.Token()
	if e != nil {
		return Result{}, "", e
	}
	issued := ""
	res, e := s.mutateIntent(ctx, i, key, fingerprint, "identity.issued", false, func(tx pgx.Tx) (any, int, error) {
		var id string
		var created time.Time
		if granted, e := scimAccountRole(ctx, tx, r.Actor); e != nil {
			return nil, 0, e
		} else if granted != "" && (r.Role == "worker" || r.Role == "provisioner" || scimRanks[r.Role] > scimRanks[granted]) {
			return nil, 0, ErrCredentialAccount
		}
		if e := tx.QueryRow(ctx, `SELECT id,created_at FROM cratectl.credential_issue($1,$2,$3,$4,$5,$6)`,
			i.CredentialHash, crypt.Digest([]byte(token)), r.Actor, r.Role, r.Expires, r.Description).Scan(&id, &created); e != nil {
			return nil, 0, e
		}
		issued = token
		return map[string]any{"id": id, "actor": r.Actor, "role": r.Role, "expires_at": r.Expires.UTC(), "created_at": created.UTC(),
			"description": r.Description, "token": nil}, 201, nil
	})
	if e != nil {
		return Result{}, "", credentialError(e)
	}
	if res.Replay {
		issued = ""
	}
	return res, issued, nil
}

// RevokeCredential revokes a credential at once, or with a grace period
// shortens its expiry to that instant.
func (s *Store) RevokeCredential(ctx context.Context, i Identity, key, fingerprint, id string, grace time.Duration) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	if !ValidCredentialID(id) || grace < 0 || grace > CredentialMaxGrace {
		return Result{}, ErrCredentialInput
	}
	res, e := s.mutateIntent(ctx, i, key, fingerprint, "identity.revoked", false, func(tx pgx.Tx) (any, int, error) {
		var actor, role, state string
		var expires time.Time
		e := tx.QueryRow(ctx, `SELECT actor,role,state,expires_at FROM cratectl.credential_revoke($1,$2,clock_timestamp()+make_interval(secs=>$3::double precision))`,
			i.CredentialHash, id, grace.Seconds()).Scan(&actor, &role, &state, &expires)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		if e != nil {
			return nil, 0, e
		}
		return map[string]any{"id": id, "actor": actor, "role": role, "state": state, "expires_at": expires.UTC()}, 200, nil
	})
	return res, credentialError(e)
}

// SessionSources are the sign-in methods whose sessions RevokeSessions ends.
var SessionSources = []string{"oidc", "saml", "passkey"}

// maxSessionRevocation bounds one call; more sessions are left for the next.
const maxSessionRevocation = 1000

// SessionRevocation selects sign-in sessions. An empty field selects all.
type SessionRevocation struct {
	Source string `json:"source,omitempty"`
	Actor  string `json:"actor,omitempty"`
}

// RevokeSessions ends the active sessions that sign-in issued, at once.
// A session is recorded as issued by its sign-in method and described with it.
// A service credential matches only if an administrator whose actor is named
// after a sign-in method issued it with such a description. The caller's own
// session and the last active administrator are kept, as RevokeCredential
// keeps them.
func (s *Store) RevokeSessions(ctx context.Context, i Identity, key, fingerprint string, r SessionRevocation) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	if r.Source != "" && !slices.Contains(SessionSources, r.Source) || r.Actor != "" && !Name.MatchString(r.Actor) {
		return Result{}, ErrCredentialInput
	}
	res, e := s.mutateIntent(ctx, i, key, fingerprint, "identity.sessions.revoked", false, func(tx pgx.Tx) (any, int, error) {
		sources := SessionSources
		if r.Source != "" {
			sources = []string{r.Source}
		}
		var ids []string
		for after := ""; len(ids) <= maxSessionRevocation; {
			var page []string
			last, seen := "", 0
			rows, e := tx.Query(ctx, `SELECT id,COALESCE(created_by=ANY($3) AND starts_with(description,created_by||' ') AND NOT revoked AND expires_at>clock_timestamp() AND ($4='' OR actor=$4),false)
FROM cratectl.credentials_list($1,$2,1001)`, i.CredentialHash, after, sources, r.Actor)
			if e != nil {
				return nil, 0, e
			}
			for rows.Next() {
				var session bool
				if e := rows.Scan(&last, &session); e != nil {
					rows.Close()
					return nil, 0, e
				}
				seen++
				if session {
					page = append(page, last)
				}
			}
			rows.Close()
			if e := rows.Err(); e != nil {
				return nil, 0, e
			}
			ids = append(ids, page...)
			if seen < 1001 {
				break
			}
			after = last
		}
		more := len(ids) > maxSessionRevocation
		revoked, kept := 0, 0
		for _, id := range ids[:min(len(ids), maxSessionRevocation)] {
			// A protected credential fails its own savepoint, not the call.
			one, e := tx.Begin(ctx)
			if e != nil {
				return nil, 0, e
			}
			if _, e = one.Exec(ctx, `SELECT state FROM cratectl.credential_revoke($1,$2,clock_timestamp())`, i.CredentialHash, id); e == nil {
				if e = one.Commit(ctx); e != nil {
					return nil, 0, e
				}
				revoked++
				continue
			}
			if rollback := one.Rollback(ctx); rollback != nil {
				return nil, 0, rollback
			}
			if !errors.Is(credentialError(e), ErrCredentialProtected) {
				return nil, 0, e
			}
			kept++
		}
		return map[string]any{"source": r.Source, "actor": r.Actor, "revoked": revoked, "kept": kept, "more": more}, 200, nil
	})
	return res, credentialError(e)
}

// RotateCredential issues a replacement with the same actor and role and
// revokes the old credential, at once or after a grace period, in one
// transaction. The new token is returned once.
func (s *Store) RotateCredential(ctx context.Context, i Identity, key, fingerprint, id string, expires time.Time, grace time.Duration) (Result, string, error) {
	if i.Role != "admin" {
		return Result{}, "", ErrDenied
	}
	now := time.Now()
	if !ValidCredentialID(id) || grace < 0 || grace > CredentialMaxGrace || !expires.After(now) || expires.After(now.Add(CredentialMaxLifetime)) {
		return Result{}, "", ErrCredentialInput
	}
	token, e := crypt.Token()
	if e != nil {
		return Result{}, "", e
	}
	issued := ""
	res, e := s.mutateIntent(ctx, i, key, fingerprint, "identity.rotated", false, func(tx pgx.Tx) (any, int, error) {
		var newID, actor, role, state string
		var created, oldExpires time.Time
		e := tx.QueryRow(ctx, `SELECT id,actor,role,created_at,old_state,old_expires_at FROM cratectl.credential_rotate($1,$2,$3,$4,clock_timestamp()+make_interval(secs=>$5::double precision))`,
			i.CredentialHash, id, crypt.Digest([]byte(token)), expires, grace.Seconds()).Scan(&newID, &actor, &role, &created, &state, &oldExpires)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		if e != nil {
			return nil, 0, e
		}
		issued = token
		return map[string]any{"id": newID, "actor": actor, "role": role, "expires_at": expires.UTC(), "created_at": created.UTC(), "token": nil,
			"replaced": map[string]any{"id": id, "state": state, "expires_at": oldExpires.UTC()}}, 201, nil
	})
	if e != nil {
		return Result{}, "", credentialError(e)
	}
	if res.Replay {
		issued = ""
	}
	return res, issued, nil
}
