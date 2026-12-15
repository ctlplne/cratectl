// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

const GitLFSFormat = "git-lfs"
const GitLFSMedia = "application/octet-stream"

// GitLFSObjectDirectory holds every object of a Git LFS repository, addressed
// by its SHA-256 object ID: objects/OID[0:2]/OID[2:4]/OID.
const GitLFSObjectDirectory = "objects/"

var gitLFSOID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidGitLFSOID(oid string) bool { return gitLFSOID.MatchString(oid) }

// GitLFSVerifiedObject allows simultaneous readers of a zero-TTL immutable
// object to use the same verified generation. Renewing that generation from
// the same bytes for each reader would invalidate concurrent transfers. A
// source edit or explicit invalidation still requires a new binding.
func (r Retrieval) GitLFSVerifiedObject(repo Repository) bool {
	return repo.Format == GitLFSFormat && repo.Mode == "proxy" && repo.Settings.Cache.FreshSeconds == 0 &&
		r.Repository == repo.Name && r.SourceRevision == repo.SourceRevision && !r.SourceChanged &&
		r.State == "ready" && r.LastStatus == 200 && r.ValidationRoot == r.Path &&
		r.Generation > 0 && r.ValidationGeneration == r.Generation
}

func GitLFSObjectPath(oid string) string {
	return GitLFSObjectDirectory + oid[:2] + "/" + oid[2:4] + "/" + oid
}

// ValidateGitLFSArtifact checks that an artifact is one Git LFS object: its
// path is derived from its object ID, which is the SHA-256 of its bytes.
func ValidateGitLFSArtifact(a Artifact) (string, error) {
	oid := a.Digest
	if !ValidGitLFSOID(oid) || a.Path != GitLFSObjectPath(oid) || a.MediaType != GitLFSMedia || a.Size < 1 || !emptyGitLFSMetadata(a.Metadata) {
		return "", ErrConflict
	}
	return oid, nil
}

// emptyGitLFSMetadata accepts the stored forms of no metadata: an object's
// identity is its path and digest alone.
func emptyGitLFSMetadata(m []byte) bool {
	value := strings.TrimSpace(string(m))
	return value == "" || value == "null" || value == "{}"
}

// PublishGitLFSObject commits one staged, digest-verified object through the
// mutation journal. An object ID names its bytes, so publishing the same
// object again is idempotent.
func (s *Store) PublishGitLFSObject(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateGitLFSArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "git-lfs.object.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != GitLFSFormat || r.Mode != "hosted" || r.Settings.Replication != nil {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// GitLFSProxyCached reads a proxy's cached object whatever its decision,
// review or lifecycle state. A fill uses it so a cached object is never
// fetched again; it is never served.
func (s *Store) GitLFSProxyCached(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	a := Artifact{Repository: repo, Path: path}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != GitLFSFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		// Only empty metadata is valid, so a prefix suffices to refuse any other.
		var metadata string
		err = tx.QueryRow(ctx, `SELECT left(digest,65),size,left(media_type,100),left(metadata::text,64)
FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&a.Digest, &a.Size, &a.MediaType, &metadata)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		a.Metadata = []byte(metadata)
		return err
	})
	if err != nil {
		return a, err
	}
	_, err = ValidateGitLFSArtifact(a)
	return a, err
}

// validateGitLFSRetrieval checks a proxy fill in the completing transaction:
// the object's path is derived from its object ID, which is the SHA-256 of
// the bytes filled.
func validateGitLFSRetrieval(repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 {
		return nil
	}
	if result.Object == nil {
		return ErrConflict
	}
	_, err := ValidateGitLFSArtifact(Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata})
	return err
}
