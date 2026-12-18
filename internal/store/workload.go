// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// A workload trust policy lets a CI or workload identity token signed by a
// trusted issuer key be exchanged for a short-lived cratectl credential for
// one actor and role. cratectl verifies tokens; it never issues identity
// tokens or holds signing keys (GOAL section 4.1).

const (
	MaxWorkloadPolicies = 128
	maxPolicyKeys       = 16
	maxPolicyClaims     = 32
	tenantName          = `^[a-z][a-z0-9-]{0,62}$`
)

var (
	tenantPattern = regexp.MustCompile(tenantName)
	claimName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$`)
)

// WorkloadPolicy is one trust policy.
type WorkloadPolicy struct {
	Name          string            `json:"name"`
	Issuer        string            `json:"issuer"`
	Audience      string            `json:"audience"`
	PublicKeys    []string          `json:"public_keys"`
	Claims        map[string]string `json:"claims"`
	Actor         string            `json:"actor"`
	Role          string            `json:"role"`
	MaxTTLSeconds int               `json:"max_ttl_seconds"`
	Enabled       bool              `json:"enabled"`
	Revision      int64             `json:"revision"`
	// DiscoverKeys reads the issuer's signing keys from its OpenID
	// discovery document and JSON Web Key Set instead of pinned
	// public_keys, through Networks when the issuer is private (ADR 0168).
	DiscoverKeys bool     `json:"discover_keys,omitempty"`
	Networks     []string `json:"networks,omitempty"`
}

// WorkloadAttribution is the workload identity behind an exchanged
// credential: the trust policy, issuer, subject and the claims the policy
// matched.
type WorkloadAttribution struct {
	Policy       string            `json:"policy"`
	Issuer       string            `json:"issuer"`
	Subject      string            `json:"subject"`
	Claims       map[string]string `json:"claims"`
	CredentialID string            `json:"credential_id"`
}

// WorkloadKeys supplies a discovering policy's verification keys as PEM
// public keys; fresh bypasses any cache after keys failed to verify.
type WorkloadKeys func(ctx context.Context, p WorkloadPolicy, fresh bool) ([]string, error)

// workloadAttributionInTx reports the workload identity behind the
// caller's credential, if an exchange issued it.
func workloadAttributionInTx(ctx context.Context, tx pgx.Tx, i Identity) (*WorkloadAttribution, error) {
	if i.CredentialHash == "" {
		return nil, nil
	}
	var a WorkloadAttribution
	var claims []byte
	err := tx.QueryRow(ctx, `SELECT policy,issuer,subject,claims,credential_id FROM cratectl.workload_credentials WHERE credential_hash=$1 AND expires_at>clock_timestamp()`, i.CredentialHash).
		Scan(&a.Policy, &a.Issuer, &a.Subject, &claims, &a.CredentialID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(claims, &a.Claims) != nil {
		return nil, errors.New("invalid durable workload credential")
	}
	return &a, nil
}

func (p WorkloadPolicy) valid() bool {
	issuer, err := url.Parse(p.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" || len(p.Issuer) > 512 {
		return false
	}
	if !Name.MatchString(p.Name) || !Name.MatchString(p.Actor) || p.Role != "reader" && p.Role != "writer" || p.MaxTTLSeconds < 60 || p.MaxTTLSeconds > 3600 {
		return false
	}
	if !printable(p.Audience, 512) || p.Audience == "" || len(p.PublicKeys) > maxPolicyKeys || len(p.Claims) > maxPolicyClaims || len(p.Networks) > 16 {
		return false
	}
	// Keys are pinned or discovered, never both.
	if (len(p.PublicKeys) == 0) != p.DiscoverKeys {
		return false
	}
	for _, network := range p.Networks {
		if _, err := netip.ParsePrefix(network); err != nil {
			return false
		}
	}
	// A policy must pin the subject or other identifying claims; an issuer
	// alone admits every workload it signs for.
	if len(p.Claims) == 0 {
		return false
	}
	for _, key := range p.PublicKeys {
		if _, err := crypt.ParseTrustedKey(key); err != nil {
			return false
		}
	}
	for key, value := range p.Claims {
		if !claimName.MatchString(key) || value == "" || !printable(value, 512) || key == "iss" || key == "aud" || key == "exp" || key == "nbf" || key == "iat" {
			return false
		}
	}
	return true
}

// SetWorkloadPolicy creates or replaces a policy; administrators only.
func (s *Store) SetWorkloadPolicy(ctx context.Context, i Identity, p WorkloadPolicy) (WorkloadPolicy, error) {
	if i.Role != "admin" {
		return p, ErrDenied
	}
	if !p.valid() {
		return p, ErrConflict
	}
	if p.PublicKeys == nil {
		p.PublicKeys = []string{}
	}
	if p.Networks == nil {
		p.Networks = []string{}
	}
	keys, _ := json.Marshal(p.PublicKeys)
	claims, _ := json.Marshal(p.Claims)
	networks, _ := json.Marshal(p.Networks)
	_, err := s.Mutate(ctx, i, "", "", "identity.workload_policy.changed", func(tx pgx.Tx) (any, int, error) {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.workload_trust_policies WHERE name<>$1`, p.Name).Scan(&count); err != nil {
			return nil, 0, err
		}
		if count >= MaxWorkloadPolicies {
			return nil, 0, ErrConflict
		}
		if err := tx.QueryRow(ctx, `INSERT INTO cratectl.workload_trust_policies(tenant,name,issuer,audience,public_keys,claims,actor,role,max_ttl_seconds,enabled,revision,discover_keys,networks)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$11,$12) ON CONFLICT(tenant,name) DO UPDATE SET issuer=excluded.issuer,audience=excluded.audience,public_keys=excluded.public_keys,
 claims=excluded.claims,actor=excluded.actor,role=excluded.role,max_ttl_seconds=excluded.max_ttl_seconds,enabled=excluded.enabled,revision=cratectl.workload_trust_policies.revision+1,
 discover_keys=excluded.discover_keys,networks=excluded.networks
 RETURNING revision`, i.Tenant, p.Name, p.Issuer, p.Audience, keys, claims, p.Actor, p.Role, p.MaxTTLSeconds, p.Enabled, p.DiscoverKeys, networks).Scan(&p.Revision); err != nil {
			return nil, 0, err
		}
		// The journal records the policy without its keys' PEM text.
		return map[string]any{"name": p.Name, "issuer": p.Issuer, "audience": p.Audience, "claims": p.Claims, "actor": p.Actor, "role": p.Role,
			"max_ttl_seconds": p.MaxTTLSeconds, "enabled": p.Enabled, "revision": p.Revision, "keys": len(p.PublicKeys), "discover_keys": p.DiscoverKeys, "networks": p.Networks}, 200, nil
	})
	return p, err
}

// WorkloadPolicies lists the tenant's policies; administrators only.
func (s *Store) WorkloadPolicies(ctx context.Context, i Identity) ([]WorkloadPolicy, error) {
	out := []WorkloadPolicy{}
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT name FROM cratectl.workload_trust_policies ORDER BY name LIMIT $1`, MaxWorkloadPolicies)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, name := range names {
			p, err := workloadPolicyInTx(ctx, tx, name)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

func workloadPolicyInTx(ctx context.Context, tx pgx.Tx, name string) (WorkloadPolicy, error) {
	p := WorkloadPolicy{Name: name}
	var keys, claims, networks []byte
	err := tx.QueryRow(ctx, `SELECT issuer,audience,public_keys,claims,actor,role,max_ttl_seconds,enabled,revision,discover_keys,networks FROM cratectl.workload_trust_policies WHERE name=$1`, name).
		Scan(&p.Issuer, &p.Audience, &keys, &claims, &p.Actor, &p.Role, &p.MaxTTLSeconds, &p.Enabled, &p.Revision, &p.DiscoverKeys, &networks)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	if json.Unmarshal(keys, &p.PublicKeys) != nil || json.Unmarshal(claims, &p.Claims) != nil || json.Unmarshal(networks, &p.Networks) != nil {
		return p, errors.New("invalid durable workload trust policy")
	}
	return p, nil
}

// WorkloadCredential is the result of an exchange. Token is returned once.
type WorkloadCredential struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Actor     string    `json:"actor"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Subject   string    `json:"subject"`
}

const exchangeSkew = 60 * time.Second

// checkWorkloadClaims checks issuer, audience, time bounds and the policy's
// required claims, and returns the subject.
func checkWorkloadClaims(raw json.RawMessage, p WorkloadPolicy, now time.Time) (string, map[string]string, error) {
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return "", nil, ErrUnauthenticated
	}
	text := func(key string) string {
		v, _ := claims[key].(string)
		return v
	}
	number := func(key string) (time.Time, bool) {
		v, ok := claims[key].(float64)
		if !ok || math.IsNaN(v) || v < 0 || v > 1<<40 {
			return time.Time{}, false
		}
		return time.Unix(int64(v), 0), true
	}
	if text("iss") != p.Issuer {
		return "", nil, ErrUnauthenticated
	}
	audiences := []string{}
	switch aud := claims["aud"].(type) {
	case string:
		audiences = append(audiences, aud)
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok {
				audiences = append(audiences, s)
			}
		}
	}
	if !slices.Contains(audiences, p.Audience) {
		return "", nil, ErrUnauthenticated
	}
	exp, ok := number("exp")
	if !ok || !now.Before(exp.Add(exchangeSkew)) {
		return "", nil, ErrUnauthenticated
	}
	if nbf, ok := number("nbf"); ok && now.Add(exchangeSkew).Before(nbf) {
		return "", nil, ErrUnauthenticated
	}
	if iat, ok := number("iat"); ok && now.Add(exchangeSkew).Before(iat) {
		return "", nil, ErrUnauthenticated
	}
	matched := map[string]string{}
	for key, want := range p.Claims {
		if text(key) != want {
			return "", nil, ErrUnauthenticated
		}
		matched[key] = want
	}
	subject := text("sub")
	if !printable(subject, 256) {
		return "", nil, ErrUnauthenticated
	}
	return subject, matched, nil
}

// ExchangeWorkloadToken verifies a workload token under the tenant's named,
// enabled policy and issues a credential for the policy's actor and role,
// valid for at most the policy's lifetime. Every refusal is the same
// ErrUnauthenticated so callers learn nothing about policies.
func (s *Store) ExchangeWorkloadToken(ctx context.Context, tenant, policy, token string, now time.Time, discover WorkloadKeys) (WorkloadCredential, error) {
	var out WorkloadCredential
	if !tenantPattern.MatchString(tenant) || !Name.MatchString(policy) || token == "" || len(token) > crypt.MaxJWTBytes {
		return out, ErrUnauthenticated
	}
	i := Identity{Tenant: tenant, Actor: "workload-exchange"}
	var p WorkloadPolicy
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		p, err = workloadPolicyInTx(ctx, tx, policy)
		return err
	})
	if err != nil || !p.Enabled {
		return out, ErrUnauthenticated
	}
	keys := p.PublicKeys
	if p.DiscoverKeys {
		if discover == nil {
			return out, ErrUnauthenticated
		}
		if keys, err = discover(ctx, p, false); err != nil {
			return out, ErrUnauthenticated
		}
	}
	claims, err := crypt.VerifyJWT(token, keys)
	if err != nil && p.DiscoverKeys {
		// The issuer may have rotated its keys since they were cached.
		if keys, err = discover(ctx, p, true); err == nil {
			claims, err = crypt.VerifyJWT(token, keys)
		}
	}
	if err != nil {
		return out, ErrUnauthenticated
	}
	subject, matched, err := checkWorkloadClaims(claims, p, now)
	if err != nil {
		return out, err
	}
	issued, err := crypt.Token()
	if err != nil {
		return out, err
	}
	expires := now.Add(time.Duration(p.MaxTTLSeconds) * time.Second).Add(-time.Second)
	description := "workload " + policy + " " + subject
	if len(description) > 256 {
		description = description[:256]
	}
	_, err = s.mutateIntent(ctx, i, "", "", "identity.exchanged", false, func(tx pgx.Tx) (any, int, error) {
		// The policy is re-read under the write lock: a disable or edit
		// since verification refuses the exchange.
		current, err := workloadPolicyInTx(ctx, tx, policy)
		if err != nil || !current.Enabled || current.Revision != p.Revision {
			return nil, 0, ErrUnauthenticated
		}
		if err := tx.QueryRow(ctx, `SELECT id,actor,role,expires_at FROM cratectl.credential_exchange($1,$2,$3,$4,$5)`, tenant, policy, crypt.Digest([]byte(issued)), expires, description).
			Scan(&out.ID, &out.Actor, &out.Role, &out.ExpiresAt); err != nil {
			return nil, 0, err
		}
		// What the credential records is attributed to this identity. Rows
		// a day past their credential's expiry are removed in bounded steps.
		encoded, _ := json.Marshal(matched)
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.workload_credentials(tenant,credential_hash,credential_id,policy,issuer,subject,claims,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			tenant, crypt.Digest([]byte(issued)), out.ID, policy, p.Issuer, subject, encoded, out.ExpiresAt); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.workload_credentials WHERE ctid IN (SELECT ctid FROM cratectl.workload_credentials WHERE expires_at<clock_timestamp()-interval '1 day' ORDER BY expires_at LIMIT 100)`); err != nil {
			return nil, 0, err
		}
		return map[string]any{"policy": policy, "policy_revision": p.Revision, "issuer": p.Issuer, "subject": subject, "claims": matched,
			"credential_id": out.ID, "actor": out.Actor, "role": out.Role, "expires_at": out.ExpiresAt.UTC()}, 201, nil
	})
	if err != nil {
		return WorkloadCredential{}, err
	}
	out.Token, out.Subject = issued, subject
	return out, nil
}
