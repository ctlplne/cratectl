// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"github.com/jackc/pgx/v5"
)

// A hosted Ansible repository can carry its customer's collection
// signatures: an administrator publishes the repository's OpenPGP public key,
// then a detached signature of each version's MANIFEST.json, which cratectl
// verifies against that key before keeping it. cratectl never signs.
const (
	ansibleSigningRoot      = "ansible-signing/"
	AnsibleSigningKeyPath   = ansibleSigningRoot + "key.asc"
	ansibleSignaturePrefix  = ansibleSigningRoot + "signatures/"
	AnsibleSigningKeyMedia  = "application/pgp-keys"
	AnsibleSignatureMedia   = "application/pgp-signature"
	ansibleSigningMetaLimit = 1024
)

var openPGPKeyID = regexp.MustCompile(`^[0-9A-F]{16}$`)

// AnsibleSignaturePath is where a version's signature is kept.
func AnsibleSignaturePath(namespace, name, version string) string {
	return ansibleSignaturePrefix + galaxy.FileName(namespace, name, version) + ".asc"
}

// ParseAnsibleSignaturePath reads the collection a signature path names.
func ParseAnsibleSignaturePath(p string) (string, string, string, bool) {
	file, ok := strings.CutPrefix(p, ansibleSignaturePrefix)
	file, ok2 := strings.CutSuffix(file, ".asc")
	if !ok || !ok2 {
		return "", "", "", false
	}
	namespace, name, version, ok := galaxy.ParseFileName(file)
	return namespace, name, version, ok && AnsibleSignaturePath(namespace, name, version) == p
}

// AnsibleSigningKey records the key ID of a published repository key.
type AnsibleSigningKey struct {
	KeyID     string `json:"key_id"`
	Validated bool   `json:"validated"`
}

// AnsibleSignature binds a verified signature to the collection archive and
// MANIFEST.json it covers and the key that verified it.
type AnsibleSignature struct {
	Collection string `json:"collection_sha256"`
	Manifest   string `json:"manifest_sha256"`
	KeyID      string `json:"key_id"`
	Validated  bool   `json:"validated"`
}

// ValidateAnsibleSigningArtifact accepts a stored repository key or
// collection signature.
func ValidateAnsibleSigningArtifact(a Artifact) error {
	if len(a.Metadata) > ansibleSigningMetaLimit || a.Size < 1 || !uploadDigest.MatchString(a.Digest) {
		return ErrConflict
	}
	if a.Path == AnsibleSigningKeyPath {
		var key AnsibleSigningKey
		if a.MediaType != AnsibleSigningKeyMedia || a.Size > crypt.MaxOpenPGPKeyBytes || json.Unmarshal(a.Metadata, &key) != nil ||
			!key.Validated || !openPGPKeyID.MatchString(key.KeyID) {
			return ErrConflict
		}
		return nil
	}
	var sig AnsibleSignature
	if _, _, _, ok := ParseAnsibleSignaturePath(a.Path); !ok || a.MediaType != AnsibleSignatureMedia || a.Size > crypt.MaxOpenPGPSignatureBytes ||
		json.Unmarshal(a.Metadata, &sig) != nil || !sig.Validated || !uploadDigest.MatchString(sig.Collection) ||
		!uploadDigest.MatchString(sig.Manifest) || !openPGPKeyID.MatchString(sig.KeyID) {
		return ErrConflict
	}
	return nil
}

// IsAnsibleSigningPath reports a repository key or signature path.
func IsAnsibleSigningPath(p string) bool { return strings.HasPrefix(p, ansibleSigningRoot) }

// PublishAnsibleSigning stores a repository key, or a signature bound to the
// current archive of its version and to the current key; administrators
// only. Either may be replaced, as a customer rotates keys or re-signs.
func (s *Store) PublishAnsibleSigning(ctx context.Context, i Identity, repo string, a Artifact) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if err := ValidateAnsibleSigningArtifact(a); err != nil {
		return err
	}
	_, err := s.Mutate(ctx, i, "", "", "ansible.signing.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != AnsibleFormat || r.Mode != "hosted" {
			return nil, 0, ErrDenied
		}
		if namespace, name, version, ok := ParseAnsibleSignaturePath(a.Path); ok {
			var sig AnsibleSignature
			var key AnsibleSigningKey
			var collection string
			var keyMetadata []byte
			if err := json.Unmarshal(a.Metadata, &sig); err != nil {
				return nil, 0, ErrConflict
			}
			err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, galaxy.ArtifactPath(namespace, name, version)).Scan(&collection)
			if err == nil {
				err = tx.QueryRow(ctx, `SELECT metadata FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, AnsibleSigningKeyPath).Scan(&keyMetadata)
			}
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, 0, ErrNotFound
			}
			if err != nil {
				return nil, 0, err
			}
			if json.Unmarshal(keyMetadata, &key) != nil || collection != sig.Collection || key.KeyID != sig.KeyID {
				return nil, 0, ErrConflict
			}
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

// AnsibleSigningFile reads a repository's key or a collection signature
// under the repository's own policy.
func (s *Store) AnsibleSigningFile(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != AnsibleFormat || r.Mode != "hosted" || !IsAnsibleSigningPath(path) {
			return ErrNotFound
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = ansibleSigningMetaLimit
		if a, err = readArtifact(ctx, tx, repo, path, r.RequireReview, budget); err != nil {
			return err
		}
		return ValidateAnsibleSigningArtifact(a)
	})
	return a, err
}
