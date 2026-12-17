// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Signed repository metadata (ADR 0124): cratectl never signs. A repository
// administrator publishes the customer's public key and a detached signature
// over the live repomd.xml, made with the customer's own key. The signature
// is bound to the repomd.xml it signs and served only while that is still
// the live repomd.xml.
const (
	RPMRepomdKeyPath       = "repodata/repomd.xml.key"
	RPMRepomdSignaturePath = "repodata/repomd.xml.asc"
	RPMKeyMedia            = "application/pgp-keys"
	RPMSignatureMedia      = "application/pgp-signature"
)

// RPMRepomdKey is the metadata of a repository's repodata signing key.
type RPMRepomdKey struct {
	KeyID     string `json:"key_id"`
	Validated bool   `json:"rpm_key_validated"`
}

// RPMRepomdSignature binds a detached signature to the repomd.xml it signs.
type RPMRepomdSignature struct {
	RepomdSHA256 string `json:"repomd_sha256"`
	KeyID        string `json:"key_id"`
	Validated    bool   `json:"rpm_signature_validated"`
}

// IsRPMRepodataFile reports whether path is a repository's signing key or
// repomd.xml signature.
func IsRPMRepodataFile(path string) bool {
	return path == RPMRepomdKeyPath || path == RPMRepomdSignaturePath
}

// ValidateRPMRepodataFile checks a stored signing key or signature reference.
func ValidateRPMRepodataFile(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 1 || len(a.Metadata) > 1024 {
		return ErrConflict
	}
	switch a.Path {
	case RPMRepomdKeyPath:
		var m RPMRepomdKey
		if a.MediaType != RPMKeyMedia || a.Size > crypt.MaxOpenPGPKeyBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || m.KeyID == "" {
			return ErrConflict
		}
	case RPMRepomdSignaturePath:
		var m RPMRepomdSignature
		if a.MediaType != RPMSignatureMedia || a.Size > crypt.MaxOpenPGPSignatureBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated ||
			!uploadDigest.MatchString(m.RepomdSHA256) || m.KeyID == "" {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	return nil
}

// PublishRPMRepodataFile replaces a hosted or group repository's signing key
// or repomd.xml signature; administrators only. The caller has checked a
// signature against the key and the live repomd.xml.
func (s *Store) PublishRPMRepodataFile(ctx context.Context, i Identity, repo string, a Artifact) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if err := ValidateRPMRepodataFile(a); err != nil {
		return err
	}
	_, err := s.Mutate(ctx, i, "", "", "rpm.repodata.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != RPMFormat || (r.Mode != "hosted" && r.Mode != "group") {
			return nil, 0, ErrDenied
		}
		sequence, err := nextEventSequence(ctx, tx, i)
		if err != nil {
			return nil, 0, err
		}
		replacement, err := prepareReferenceReplacement(ctx, tx, i, repo, a.Path, a.Digest, sequence)
		if err != nil {
			return nil, 0, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata) VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT(tenant,repository,path) DO UPDATE SET digest=excluded.digest,size=excluded.size,media_type=excluded.media_type,metadata=excluded.metadata,
decision=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.decision ELSE 'unassessed' END,
created_at=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.created_at ELSE now() END`,
			i.Tenant, repo, a.Path, a.Digest, a.Size, a.MediaType, a.Metadata); err != nil {
			return nil, 0, err
		}
		if err = enqueueIntegrity(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		event := map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest}
		if replacement != nil {
			event["reference_replacement"] = replacement
		}
		return event, 201, nil
	})
	return err
}

// RPMRepodataFile reads a repository's signing key or repomd.xml signature
// under the repository's own policy.
func (s *Store) RPMRepodataFile(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != RPMFormat || (r.Mode != "hosted" && r.Mode != "group") || !IsRPMRepodataFile(path) {
			return ErrNotFound
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = 1024
		if a, err = readArtifact(ctx, tx, repo, path, r.RequireReview, budget); err != nil {
			return err
		}
		return ValidateRPMRepodataFile(a)
	})
	return a, err
}
