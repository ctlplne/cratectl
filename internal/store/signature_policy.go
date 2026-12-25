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
// certificates their certificate chains must reach, and are named by the
// predicate NotationSignaturePredicate. NotationCRLs are PEM certificate
// revocation lists, supplied by the operator, that the chains are checked
// against (ADR 0184). NotationTimestampCertificates are root certificates
// of RFC 3161 time-stamping authorities: when named, each signature must
// carry a time-stamp token over its signature from an authority under one
// of them, and its chain is checked at the token's time (ADR 0213).
type SignaturePolicy struct {
	PublicKeys                    []string `json:"public_keys"`
	NotationCertificates          []string `json:"notation_certificates,omitempty"`
	NotationCRLs                  []string `json:"notation_crls,omitempty"`
	NotationTimestampCertificates []string `json:"notation_timestamp_certificates,omitempty"`
	// CertificateRoots are PEM root certificates (private PKI) that the
	// certificate of a Sigstore bundle signed with a certificate must chain
	// to for code signing; CertificateIdentities, when named, are the email
	// or URI subject alternative names one of which that certificate must
	// carry.
	CertificateRoots      []string `json:"certificate_roots,omitempty"`
	CertificateIdentities []string `json:"certificate_identities,omitempty"`
	RequiredPredicates    []string `json:"required_predicates"`
	// SwiftCertificates are the PEM root certificates that Swift release
	// signatures (cms-1.0.0) must chain to for code signing; RequireSigned
	// refuses unsigned Swift releases. They apply only to Swift repositories.
	SwiftCertificates []string `json:"swift_certificates,omitempty"`
	// RubyGemsCertificates are the PEM root certificates gem signatures
	// (gem cert) must chain to (ADR 0218); RequireSigned refuses unsigned
	// gems. They apply only to RubyGems repositories.
	RubyGemsCertificates []string `json:"rubygems_certificates,omitempty"`
	RequireSigned        bool     `json:"require_signed,omitempty"`
}

// NotationSignaturePredicate names a Notary Project signature requirement.
const NotationSignaturePredicate = "application/vnd.cncf.notary.signature"

// validFor checks a policy for one repository format: OCI policies name keys
// or Notation roots and required predicates; Swift and RubyGems policies name
// 1–16 roots of their own.
func (p SignaturePolicy) validFor(format string) bool {
	others := len(p.PublicKeys) + len(p.NotationCertificates) + len(p.NotationCRLs) + len(p.NotationTimestampCertificates) + len(p.RequiredPredicates) +
		len(p.CertificateRoots) + len(p.CertificateIdentities)
	if format == SwiftFormat {
		if len(p.SwiftCertificates) == 0 || len(p.SwiftCertificates) > 16 || others+len(p.RubyGemsCertificates) > 0 {
			return false
		}
		_, err := crypt.ParseTrustedCertificates(p.SwiftCertificates)
		return err == nil
	}
	if format == RubyGemsFormat {
		if len(p.RubyGemsCertificates) == 0 || len(p.RubyGemsCertificates) > 16 || others+len(p.SwiftCertificates) > 0 {
			return false
		}
		_, err := crypt.ParseTrustedCertificates(p.RubyGemsCertificates)
		return err == nil
	}
	if format != "oci" || len(p.SwiftCertificates) > 0 || len(p.RubyGemsCertificates) > 0 || p.RequireSigned {
		return false
	}
	if len(p.PublicKeys)+len(p.NotationCertificates)+len(p.CertificateRoots) == 0 || len(p.PublicKeys) > 16 || len(p.NotationCertificates) > 16 || len(p.CertificateRoots) > 16 ||
		len(p.RequiredPredicates) == 0 || len(p.RequiredPredicates) > 8 || len(p.CertificateIdentities) > 16 || len(p.CertificateIdentities) > 0 && len(p.CertificateRoots) == 0 {
		return false
	}
	if len(p.CertificateRoots) > 0 {
		if _, err := crypt.ParseTrustedCertificates(p.CertificateRoots); err != nil {
			return false
		}
	}
	for n, identity := range p.CertificateIdentities {
		if !printable(identity, 256) || slices.Contains(p.CertificateIdentities[:n], identity) {
			return false
		}
	}
	if len(p.NotationCertificates) > 0 {
		if _, err := crypt.ParseTrustedCertificates(p.NotationCertificates); err != nil {
			return false
		}
	}
	if len(p.NotationCRLs) > 16 || len(p.NotationCRLs) > 0 && len(p.NotationCertificates) == 0 {
		return false
	}
	if _, err := crypt.ParseRevocationLists(p.NotationCRLs); err != nil {
		return false
	}
	if len(p.NotationTimestampCertificates) > 16 || len(p.NotationTimestampCertificates) > 0 && len(p.NotationCertificates) == 0 {
		return false
	}
	if len(p.NotationTimestampCertificates) > 0 {
		if _, err := crypt.ParseTrustedCertificates(p.NotationTimestampCertificates); err != nil {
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

// SetSignaturePolicy replaces the signature policy of a hosted OCI
// repository or a hosted or proxy Swift or RubyGems repository, or removes it
// when policy is nil; administrators only.
func (s *Store) SetSignaturePolicy(ctx context.Context, i Identity, repo string, policy *SignaturePolicy) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	_, err := s.Mutate(ctx, i, "", "", "repository.signature_policy.changed", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return nil, 0, err
		}
		if !(r.Format == "oci" && r.Mode == "hosted" || (r.Format == SwiftFormat || r.Format == RubyGemsFormat) && (r.Mode == "hosted" || r.Mode == "proxy")) ||
			policy != nil && !policy.validFor(r.Format) {
			return nil, 0, ErrConflict
		}
		// A proxy's policy governs what it caches and serves; a hosted
		// repository's also needs write authority, as publication does.
		if r.Mode == "hosted" {
			if _, err := repositoryInTx(ctx, tx, i, repo, "write"); err != nil {
				return nil, 0, err
			}
		}
		value := []byte("null")
		summary := map[string]any{"repository": repo, "enforced": policy != nil}
		if policy != nil {
			if value, err = json.Marshal(policy); err != nil {
				return nil, 0, err
			}
			summary["policy"] = policy
			switch r.Format {
			case SwiftFormat:
				summary["swift_certificates"], summary["require_signed"] = len(policy.SwiftCertificates), policy.RequireSigned
			case RubyGemsFormat:
				summary["rubygems_certificates"], summary["require_signed"] = len(policy.RubyGemsCertificates), policy.RequireSigned
			default:
				summary["keys"], summary["required_predicates"] = len(policy.PublicKeys), policy.RequiredPredicates
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=CASE WHEN $2::jsonb='null'::jsonb THEN settings-'signature_policy' ELSE jsonb_set(settings,'{signature_policy}',$2::jsonb,true) END WHERE name=$1`, repo, value); err != nil {
			return nil, 0, err
		}
		return answered{summary, map[string]any{"repository": repo, "enforced": policy != nil}}, 200, nil
	})
	return err
}
