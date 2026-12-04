// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"time"

	"ctlplne.dev/cratectl/internal/rubygem"
	"github.com/jackc/pgx/v5"
)

const RubyGemsFormat = "rubygems"
const RubyGemsMedia = "application/x-tar"
const rubyGemsMetadataLimit = 2 << 20

// RubyGem is the registry view of one published .gem archive.
type RubyGem struct {
	Spec      rubygem.Spec `json:"spec"`
	Validated bool         `json:"archive_validated"`
}

// RubyGemEntry is one current, consumable gem in an index.
type RubyGemEntry struct {
	Spec    rubygem.Spec
	Digest  string
	Created time.Time
}

func ValidateRubyGemArtifact(a Artifact) (RubyGem, error) {
	var gem RubyGem
	if a.MediaType != RubyGemsMedia || a.Size < 512 || a.Size > rubygem.MaxGemBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > rubyGemsMetadataLimit || json.Unmarshal(a.Metadata, &gem) != nil || !gem.Validated || !gem.Spec.Valid() ||
		gem.Spec.GemPath() != a.Path {
		return RubyGem{}, ErrConflict
	}
	return gem, nil
}

func (s *Store) PublishRubyGem(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateRubyGemArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "rubygems.gem.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != RubyGemsFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// RubyGems lists current gems the caller may consume in one snapshot: denied,
// deleted and unapproved bytes are omitted. A non-empty name restricts the
// listing to that gem; prefix narrows the scan to archives whose file name
// starts with it, and every row is still matched on its recorded name.
func (s *Store) RubyGems(ctx context.Context, i Identity, repo, name string, limit int) ([]RubyGemEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	if name != "" && !rubygem.ValidName(name) {
		return nil, ErrNotFound
	}
	var entries []RubyGemEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != RubyGemsFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		entries, err = rubyGemsInTx(ctx, tx, repo, r.RequireReview, name, limit)
		return err
	})
	return entries, err
}

// rubyGemsInTx lists one hosted repository's consumable gems, or one gem's
// releases when name is set, in path order. review requires an allowed
// decision on each digest.
func rubyGemsInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, name string, limit int) ([]RubyGemEntry, error) {
	prefix := rubygem.GemDirectory
	if name != "" {
		prefix += name + "-"
	}
	rows, err := tx.Query(ctx, `SELECT left(a.path,300),left(a.digest,65),a.size,a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, RubyGemsMedia, review, prefix, limit+1, rubyGemsMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []RubyGemEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		a := Artifact{MediaType: RubyGemsMedia}
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &created, &a.Metadata); err != nil {
			return nil, err
		}
		gem, err := ValidateRubyGemArtifact(a)
		if err != nil {
			return nil, err
		}
		if name == "" || gem.Spec.Name == name {
			entries = append(entries, RubyGemEntry{Spec: gem.Spec, Digest: a.Digest, Created: created})
		}
	}
	return entries, rows.Err()
}
