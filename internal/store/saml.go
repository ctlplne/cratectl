// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// SAMLSettings is a tenant's SAML 2.0 identity provider for sign-in (ADR
// 0144). The provider's signing certificates and endpoints come from its
// metadata, read at sign-in from IdPMetadataURL.
type SAMLSettings struct {
	IdPMetadataURL string `json:"idp_metadata_url"`
	// ActorAttribute names the attribute holding the cratectl actor; empty
	// uses the assertion's NameID.
	ActorAttribute    string            `json:"actor_attribute,omitempty"`
	GroupsAttribute   string            `json:"groups_attribute"`
	RoleMappings      map[string]string `json:"role_mappings"`
	MaxSessionSeconds int               `json:"max_session_seconds"`
	Networks          []string          `json:"networks,omitempty"`
	// RequireEncryptedAssertions refuses a response whose assertion is not
	// encrypted to cratectl's SP encryption certificate.
	RequireEncryptedAssertions bool  `json:"require_encrypted_assertions,omitempty"`
	Enabled                    bool  `json:"enabled"`
	Revision                   int64 `json:"revision"`
}

// Validate checks settings before they are stored.
func (o SAMLSettings) Validate() error {
	u, err := url.Parse(o.IdPMetadataURL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || len(o.IdPMetadataURL) > 512 {
		return errors.New("idp_metadata_url must be an http(s) URL")
	}
	if (o.ActorAttribute != "" && !samlAttributeName(o.ActorAttribute)) || !samlAttributeName(o.GroupsAttribute) {
		return errors.New("invalid attribute name")
	}
	if o.MaxSessionSeconds < 300 || o.MaxSessionSeconds > 43200 || len(o.RoleMappings) < 1 || len(o.RoleMappings) > 256 || len(o.Networks) > 16 {
		return errors.New("max_session_seconds is 300-43200; map 1-256 groups; at most 16 networks")
	}
	for group, role := range o.RoleMappings {
		if group == "" || len(group) > 256 || (role != "reader" && role != "writer" && role != "admin") {
			return errors.New("map group names to reader, writer or admin")
		}
	}
	return nil
}

func samlAttributeName(s string) bool { return s != "" && len(s) <= 256 && printable(s, 256) }

// SetSAML replaces the tenant's SAML provider; administrators only.
func (s *Store) SetSAML(ctx context.Context, i Identity, o SAMLSettings) (SAMLSettings, error) {
	if i.Role != "admin" {
		return o, ErrDenied
	}
	if err := o.Validate(); err != nil {
		return o, ErrConflict
	}
	roles := OIDCSettings{RoleMappings: o.RoleMappings}.allowedRoles()
	_, err := s.mutateIntent(ctx, i, "", "", "identity.saml.configured", false, func(tx pgx.Tx) (any, int, error) {
		config := o
		config.Revision = 0
		raw, _ := json.Marshal(config)
		if err := tx.QueryRow(ctx, `INSERT INTO cratectl.saml_providers(tenant,config,enabled,max_session_seconds,allowed_roles,revision) VALUES($1,$2,$3,$4,$5,1)
ON CONFLICT(tenant) DO UPDATE SET config=excluded.config,enabled=excluded.enabled,max_session_seconds=excluded.max_session_seconds,allowed_roles=excluded.allowed_roles,revision=cratectl.saml_providers.revision+1
RETURNING revision`, i.Tenant, raw, o.Enabled, o.MaxSessionSeconds, roles).Scan(&o.Revision); err != nil {
			return nil, 0, err
		}
		return map[string]any{"idp_metadata_url": o.IdPMetadataURL, "enabled": o.Enabled, "revision": o.Revision}, 200, nil
	})
	return o, err
}

// SAML reads a tenant's provider for the sign-in flow, without a
// credential; ErrNotFound when none is enabled unless all is set.
func (s *Store) SAML(ctx context.Context, tenant string, all bool) (SAMLSettings, error) {
	var o SAMLSettings
	if !tenantPattern.MatchString(tenant) {
		return o, ErrNotFound
	}
	err := s.Tx(ctx, Identity{Tenant: tenant, Actor: "saml-sign-in"}, false, func(tx pgx.Tx) error {
		var raw []byte
		var enabled bool
		var revision int64
		err := tx.QueryRow(ctx, `SELECT config,enabled,revision FROM cratectl.saml_providers WHERE tenant=$1`, tenant).Scan(&raw, &enabled, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}
		o.Enabled, o.Revision = enabled, revision
		return nil
	})
	if err == nil && !o.Enabled && !all {
		err = ErrNotFound
	}
	return o, err
}

// IssueSAMLSession issues a credential for an actor whose signed assertion
// the caller verified, within the provider's revision, roles and lifetime.
// A SCIM-provisioned account must still grant the role.
func (s *Store) IssueSAMLSession(ctx context.Context, tenant string, revision int64, actor, role, subject string) (OIDCSession, error) {
	var out OIDCSession
	issued, err := crypt.Token()
	if err != nil {
		return out, err
	}
	i := Identity{Tenant: tenant, Actor: "saml-sign-in"}
	_, err = s.mutateIntent(ctx, i, "", "", "identity.signed_in", false, func(tx pgx.Tx) (any, int, error) {
		var current int64
		var seconds int
		if err := tx.QueryRow(ctx, `SELECT revision,max_session_seconds FROM cratectl.saml_providers WHERE tenant=$1 AND enabled`, tenant).Scan(&current, &seconds); err != nil || current != revision {
			return nil, 0, ErrUnauthenticated
		}
		if granted, err := scimAccountRole(ctx, tx, actor); err != nil {
			return nil, 0, err
		} else if granted != "" && scimRanks[role] > scimRanks[granted] {
			return nil, 0, ErrUnauthenticated
		}
		expires := time.Now().Add(time.Duration(seconds)*time.Second - time.Second)
		description := "saml " + subject
		if len(description) > 256 {
			description = description[:256]
		}
		if err := tx.QueryRow(ctx, `SELECT expires_at FROM cratectl.saml_session_issue($1,$2,$3,$4,$5,$6)`, tenant, actor, role, crypt.Digest([]byte(issued)), expires, description).Scan(&out.ExpiresAt); err != nil {
			return nil, 0, err
		}
		return map[string]any{"actor": actor, "role": role, "subject": subject, "protocol": "saml", "provider_revision": revision, "expires_at": out.ExpiresAt.UTC()}, 201, nil
	})
	if err != nil {
		return OIDCSession{}, err
	}
	out.Token, out.Actor, out.Role = issued, actor, role
	return out, nil
}
