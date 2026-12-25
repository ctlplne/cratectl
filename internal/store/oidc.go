// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// OIDCSettings is a tenant's OpenID Connect provider for sign-in (ADR
// 0139). The client secret stays in the daemon's private credential file
// under ClientSecretRef.
type OIDCSettings struct {
	Issuer            string            `json:"issuer"`
	ClientID          string            `json:"client_id"`
	ClientSecretRef   string            `json:"client_secret_ref"`
	Scopes            []string          `json:"scopes"`
	ActorClaim        string            `json:"actor_claim"`
	GroupsClaim       string            `json:"groups_claim"`
	RoleMappings      map[string]string `json:"role_mappings"`
	MaxSessionSeconds int               `json:"max_session_seconds"`
	Networks          []string          `json:"networks,omitempty"`
	// RequireMFA refuses an ID token whose amr claim (RFC 8176) names
	// neither "mfa" nor at least two authentication methods (ADR 0143).
	RequireMFA bool  `json:"require_mfa,omitempty"`
	Enabled    bool  `json:"enabled"`
	Revision   int64 `json:"revision"`
}

var (
	oidcClaimName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$`)
	scopeName     = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// Validate checks settings before they are stored.
func (o OIDCSettings) Validate() error {
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || len(o.Issuer) > 512 {
		return errors.New("issuer must be an http(s) URL")
	}
	if o.ClientID == "" || len(o.ClientID) > 256 || !Name.MatchString(o.ClientSecretRef) || !oidcClaimName.MatchString(o.ActorClaim) || !oidcClaimName.MatchString(o.GroupsClaim) {
		return errors.New("supply client_id, client_secret_ref, actor_claim and groups_claim")
	}
	if o.MaxSessionSeconds < 300 || o.MaxSessionSeconds > 43200 || len(o.RoleMappings) < 1 || len(o.RoleMappings) > 256 || len(o.Scopes) > 16 || len(o.Networks) > 16 {
		return errors.New("max_session_seconds is 300-43200; map 1-256 groups; at most 16 scopes and networks")
	}
	for _, s := range o.Scopes {
		if !scopeName.MatchString(s) {
			return errors.New("invalid scope")
		}
	}
	for group, role := range o.RoleMappings {
		if group == "" || len(group) > 256 || (role != "reader" && role != "writer" && role != "admin") {
			return errors.New("map group names to reader, writer or admin")
		}
	}
	return nil
}

func (o OIDCSettings) allowedRoles() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, role := range o.RoleMappings {
		if !seen[role] {
			seen[role] = true
			out = append(out, role)
		}
	}
	sort.Strings(out)
	return out
}

// SetOIDC replaces the tenant's provider; administrators only.
func (s *Store) SetOIDC(ctx context.Context, i Identity, o OIDCSettings) (OIDCSettings, error) {
	if i.Role != "admin" {
		return o, ErrDenied
	}
	if err := o.Validate(); err != nil {
		return o, ErrConflict
	}
	_, err := s.mutateIntent(ctx, i, "", "", "identity.oidc.configured", false, func(tx pgx.Tx) (any, int, error) {
		config := o
		config.Revision = 0
		raw, _ := json.Marshal(config)
		if err := tx.QueryRow(ctx, `INSERT INTO cratectl.oidc_providers(tenant,config,enabled,max_session_seconds,allowed_roles,revision) VALUES($1,$2,$3,$4,$5,1)
ON CONFLICT(tenant) DO UPDATE SET config=excluded.config,enabled=excluded.enabled,max_session_seconds=excluded.max_session_seconds,allowed_roles=excluded.allowed_roles,revision=cratectl.oidc_providers.revision+1
RETURNING revision`, i.Tenant, raw, o.Enabled, o.MaxSessionSeconds, o.allowedRoles()).Scan(&o.Revision); err != nil {
			return nil, 0, err
		}
		// The journal keeps the whole configuration, with the roles that groups
		// get. The client secret is only named in it.
		return o, 200, nil
	})
	return o, err
}

// OIDC reads a tenant's provider for the sign-in flow, without a
// credential; ErrNotFound when none is enabled.
func (s *Store) OIDC(ctx context.Context, tenant string) (OIDCSettings, error) {
	var o OIDCSettings
	if !tenantPattern.MatchString(tenant) {
		return o, ErrNotFound
	}
	err := s.Tx(ctx, Identity{Tenant: tenant, Actor: "oidc-sign-in"}, false, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT config,enabled,revision FROM cratectl.oidc_providers WHERE tenant=$1`, tenant).Scan(&raw, &o.Enabled, &o.Revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		enabled, revision := o.Enabled, o.Revision
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}
		o.Enabled, o.Revision = enabled, revision
		return nil
	})
	if err == nil && !o.Enabled {
		err = ErrNotFound
	}
	return o, err
}

// OIDCSession is a credential issued by sign-in.
type OIDCSession struct {
	Token     string
	Actor     string
	Role      string
	ExpiresAt time.Time
}

// IssueOIDCSession issues a credential for an actor whose ID token the
// caller verified, within the provider's revision, roles and lifetime. A
// SCIM-provisioned account must still grant the role.
func (s *Store) IssueOIDCSession(ctx context.Context, tenant string, revision int64, actor, role, subject string) (OIDCSession, error) {
	var out OIDCSession
	issued, err := crypt.Token()
	if err != nil {
		return out, err
	}
	i := Identity{Tenant: tenant, Actor: "oidc-sign-in"}
	_, err = s.mutateIntent(ctx, i, "", "", "identity.signed_in", false, func(tx pgx.Tx) (any, int, error) {
		var current int64
		var seconds int
		if err := tx.QueryRow(ctx, `SELECT revision,max_session_seconds FROM cratectl.oidc_providers WHERE tenant=$1 AND enabled`, tenant).Scan(&current, &seconds); err != nil || current != revision {
			return nil, 0, ErrUnauthenticated
		}
		if granted, err := scimAccountRole(ctx, tx, actor); err != nil {
			return nil, 0, err
		} else if granted != "" && scimRanks[role] > scimRanks[granted] {
			return nil, 0, ErrUnauthenticated
		}
		expires := time.Now().Add(time.Duration(seconds)*time.Second - time.Second)
		description := "oidc " + subject
		if len(description) > 256 {
			description = description[:256]
		}
		if err := tx.QueryRow(ctx, `SELECT expires_at FROM cratectl.oidc_session_issue($1,$2,$3,$4,$5,$6)`, tenant, actor, role, crypt.Digest([]byte(issued)), expires, description).Scan(&out.ExpiresAt); err != nil {
			return nil, 0, err
		}
		return map[string]any{"actor": actor, "role": role, "subject": subject, "provider_revision": revision, "expires_at": out.ExpiresAt.UTC()}, 201, nil
	})
	if err != nil {
		return OIDCSession{}, err
	}
	out.Token, out.Actor, out.Role = issued, actor, role
	return out, nil
}
