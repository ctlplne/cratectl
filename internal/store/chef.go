// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"

	"ctlplne.dev/cratectl/internal/chefcb"
	"github.com/jackc/pgx/v5"
)

// Hosted Chef cookbook repositories (ADR 0118) store one archive per cookbook
// version with its metadata.json document.
const (
	ChefFormat       = "chef"
	ChefArchiveMedia = "application/gzip"
)

// ChefCookbook is a stored archive's metadata.
type ChefCookbook struct {
	Metadata  json.RawMessage `json:"metadata"`
	Validated bool            `json:"archive_validated"`
}

// ValidateChefArtifact checks a stored cookbook reference.
func ValidateChefArtifact(a Artifact) (ChefCookbook, chefcb.Metadata, error) {
	var cb ChefCookbook
	c, ok := chefcb.ParseArchivePath(a.Path)
	if !ok || a.MediaType != ChefArchiveMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > chefcb.MaxArchiveBytes ||
		len(a.Metadata) > 2*chefcb.MaxMetadataBytes || json.Unmarshal(a.Metadata, &cb) != nil || !cb.Validated {
		return ChefCookbook{}, chefcb.Metadata{}, ErrConflict
	}
	m, err := chefcb.Check(cb.Metadata, c)
	if err != nil {
		return ChefCookbook{}, chefcb.Metadata{}, ErrConflict
	}
	return cb, m, nil
}

// PublishChefCookbook commits one immutable cookbook version.
func (s *Store) PublishChefCookbook(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, _, err := ValidateChefArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "chef.cookbook.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != ChefFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := notDeletedInTx(ctx, tx, repo, a.Path); err != nil {
			return nil, 0, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, a.Path).Scan(&exists); err != nil {
			return nil, 0, err
		}
		if exists {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// ChefUniverse lists every consumable cookbook version under current
// decisions, review and lifecycle.
func (s *Store) ChefUniverse(ctx context.Context, i Identity, repo string, limit int) ([]Artifact, error) {
	var out []Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ChefFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND starts_with(a.path,'cookbooks/') AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $4`, repo, ChefArchiveMedia, r.RequireReview, limit+1, 2*chefcb.MaxMetadataBytes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
				return err
			}
			if len(out) >= limit {
				return ErrMetadataLimit
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ChefCookbookVersion reads one consumable cookbook version.
func (s *Store) ChefCookbookVersion(ctx context.Context, i Identity, repo string, c chefcb.Coordinate) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ChefFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = 2 * chefcb.MaxMetadataBytes
		if a, err = readArtifact(ctx, tx, repo, c.ArchivePath(), r.RequireReview, budget); err != nil {
			return err
		}
		_, _, err = ValidateChefArtifact(a)
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return a, err
}
