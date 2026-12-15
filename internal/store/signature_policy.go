// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"slices"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// CosignSignaturePredicate is the predicate type of a cosign signature in a
// Sigstore bundle.
const CosignSignaturePredicate = "https://sigstore.dev/cosign/sign/v1"

// SignaturePolicy makes a hosted OCI repository serve an image manifest only
// when Sigstore bundles attached to it as referrers verify, offline, under
// the repository's own trusted keys for every required predicate type: a
// cosign signature, an in-toto or SLSA provenance attestation, or others.
//
// Notary Project signatures are trusted through NotationCertificates, root
// certificates their x5c chains must reach, and are named by the predicate
// NotationSignaturePredicate.
type SignaturePolicy struct {
	PublicKeys           []string `json:"public_keys"`
	NotationCertificates []string `json:"notation_certificates,omitempty"`
	RequiredPredicates   []string `json:"required_predicates"`
}

// NotationSignaturePredicate names a Notary Project signature requirement.
const NotationSignaturePredicate = "application/vnd.cncf.notary.signature"

func (p SignaturePolicy) valid() bool {
	if len(p.PublicKeys)+len(p.NotationCertificates) == 0 || len(p.PublicKeys) > 16 || len(p.NotationCertificates) > 16 || len(p.RequiredPredicates) == 0 || len(p.RequiredPredicates) > 8 {
		return false
	}
	if len(p.NotationCertificates) > 0 {
		if _, err := crypt.ParseTrustedCertificates(p.NotationCertificates); err != nil {
			return false
		}
	}
	for _, key := range p.PublicKeys {
		if _, err := crypt.ParseTrustedKey(key); err != nil {
			return false
		}
	}
	for n, predicate := range p.RequiredPredicates {
		if predicate == "" || !printable(predicate, 256) || slices.Contains(p.RequiredPredicates[:n], predicate) {
			return false
		}
	}
	return true
}

// SetSignaturePolicy replaces a hosted OCI repository's signature policy, or
// removes it when policy is nil; administrators only.
func (s *Store) SetSignaturePolicy(ctx context.Context, i Identity, repo string, policy *SignaturePolicy) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if policy != nil && !policy.valid() {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "repository.signature_policy.changed", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != "oci" {
			return nil, 0, ErrConflict
		}
		value := []byte("null")
		summary := map[string]any{"repository": repo, "enforced": policy != nil}
		if policy != nil {
			if value, err = json.Marshal(policy); err != nil {
				return nil, 0, err
			}
			summary["keys"], summary["required_predicates"] = len(policy.PublicKeys), policy.RequiredPredicates
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=CASE WHEN $2::jsonb='null'::jsonb THEN settings-'signature_policy' ELSE jsonb_set(settings,'{signature_policy}',$2::jsonb,true) END WHERE name=$1`, repo, value); err != nil {
			return nil, 0, err
		}
		return summary, 200, nil
	})
	return err
}
