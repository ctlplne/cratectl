// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"

	"ctlplne.dev/cratectl/internal/bower"
	"github.com/jackc/pgx/v5"
)

// Hosted Bower repositories (ADR 0151) keep each published version's
// tarball and the git objects of its deterministic commit. Stock bower
// resolves through the registry endpoint and git's dumb HTTP protocol; a
// version's tag is listed only while its tarball is consumable.
const (
	BowerFormat       = "bower"
	BowerPackageMedia = "application/gzip"
	BowerObjectMedia  = "application/x-git-loose-object"
	bowerMetadataSize = 4 << 10
)

// BowerResource is a stored Bower file's metadata.
type BowerResource struct {
	Kind      string `json:"bower_kind"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Commit    string `json:"commit,omitempty"`
	ObjectID  string `json:"object_id,omitempty"`
	Validated bool   `json:"bower_validated"`
}

// ValidateBowerArtifact checks a stored Bower reference.
func ValidateBowerArtifact(a Artifact) error {
	var m BowerResource
	if !uploadDigest.MatchString(a.Digest) || a.Size < 1 || len(a.Metadata) > bowerMetadataSize || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated {
		return ErrConflict
	}
	if name, version, ok := bower.ParsePackagePath(a.Path); ok {
		if m.Kind != "package" || m.Name != name || m.Version != version || len(m.Commit) != 40 || a.MediaType != BowerPackageMedia || a.Size > bower.MaxPackageBytes {
			return ErrConflict
		}
		return nil
	}
	if name, id, ok := bower.ParseObjectPath(a.Path); ok && m.Kind == "object" && m.Name == name && m.ObjectID == id && a.MediaType == BowerObjectMedia {
		return nil
	}
	return ErrConflict
}

// PublishBower commits a version's tarball and git objects; both are
// immutable.
func (s *Store) PublishBower(ctx context.Context, i Identity, repo string, pkg Artifact, objects []Artifact) error {
	for _, a := range append([]Artifact{pkg}, objects...) {
		if err := ValidateBowerArtifact(a); err != nil {
			return err
		}
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "bower.package.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != BowerFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, append(objects, pkg)); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": pkg.Path, "digest": pkg.Digest, "objects": len(objects)}, 201, nil
	})
	return err
}

// BowerVersions lists a package's consumable versions and their commits.
func (s *Store) BowerVersions(ctx context.Context, i Identity, repo, name string) (map[string]string, error) {
	out := map[string]string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != BowerFormat {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT path FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) AND media_type=$3 ORDER BY path LIMIT 10000`, repo, name+"/", BowerPackageMedia)
		if err != nil {
			return err
		}
		paths, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, p := range paths {
			budget := repositoryReadBudget(r)
			budget.sqlMetadataBytes = bowerMetadataSize
			a, err := readArtifact(ctx, tx, repo, p, r.RequireReview, budget)
			if err != nil {
				// Deleted, denied or unreviewed versions are not offered.
				if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) || errors.Is(err, ErrDenied) {
					continue
				}
				return err
			}
			var m BowerResource
			if ValidateBowerArtifact(a) == nil && json.Unmarshal(a.Metadata, &m) == nil && m.Name == name {
				out[m.Version] = m.Commit
			}
		}
		return nil
	})
	return out, err
}

// ValidateBowerProxyArtifact accepts a Bower proxy's cached upstream file:
// a registry lookup, a repository's references, HEAD or pack list, or a
// loose object.
func ValidateBowerProxyArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	if _, _, ok := bower.ParseObjectPath(a.Path); ok {
		if a.MediaType != BowerObjectMedia {
			return ErrConflict
		}
		return nil
	}
	if a.Size > 1<<20 || (a.MediaType != "application/json" && a.MediaType != "text/plain; charset=utf-8") {
		return ErrConflict
	}
	return nil
}
