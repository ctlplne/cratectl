// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"time"

	"ctlplne.dev/cratectl/internal/pubpkg"
	"github.com/jackc/pgx/v5"
)

const PubFormat = "pub"
const PubArchiveMedia = "application/gzip"
const pubMetadataLimit = 512 << 10

// PubVersion is the registry view of one published package archive: the
// pubspec it declares, as JSON.
type PubVersion struct {
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	Pubspec   jsontext.Value `json:"pubspec"`
	Validated bool           `json:"archive_validated"`
}

// PubEntry is one current, consumable package version.
type PubEntry struct {
	Version PubVersion
	Digest  string
	Created time.Time
}

func ValidatePubArtifact(a Artifact) (PubVersion, error) {
	var v PubVersion
	name, version, ok := pubpkg.ParseArchivePath(a.Path)
	if !ok || a.MediaType != PubArchiveMedia || a.Size < 32 || a.Size > pubpkg.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > pubMetadataLimit || json.Unmarshal(a.Metadata, &v) != nil || !v.Validated || v.Name != name || v.Version != version {
		return PubVersion{}, ErrConflict
	}
	spec, err := pubpkg.ParsePubspecJSON(v.Pubspec)
	if err != nil || spec.Name != name || spec.Version != version {
		return PubVersion{}, ErrConflict
	}
	return v, nil
}

// PublishPubVersion commits one inspected archive through the mutation
// journal. A version never changes: identical bytes are accepted again and
// different bytes conflict.
func (s *Store) PublishPubVersion(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidatePubArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "pub.version.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != PubFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// PubVersions lists the current versions of one package the caller may
// consume, in one snapshot: denied, deleted and unapproved bytes are omitted.
// An empty name lists every package.
func (s *Store) PubVersions(ctx context.Context, i Identity, repo, name string, limit int) ([]PubEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	prefix := pubpkg.ArchiveDirectory
	if name != "" {
		prefix += name + "/versions/"
	}
	var entries []PubEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != PubFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		entries, err = pubVersionsInTx(ctx, tx, repo, r.RequireReview, prefix, limit)
		return err
	})
	return entries, err
}

// pubVersionsInTx lists one hosted repository's consumable versions under
// prefix: denied, deleted and, under review, unapproved bytes are omitted.
func pubVersionsInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, prefix string, limit int) ([]PubEntry, error) {
	rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, PubArchiveMedia, review, prefix, limit+1, pubMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []PubEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		a := Artifact{MediaType: PubArchiveMedia}
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &created, &a.Metadata); err != nil {
			return nil, err
		}
		v, err := ValidatePubArtifact(a)
		if err != nil {
			return nil, err
		}
		entries = append(entries, PubEntry{Version: v, Digest: a.Digest, Created: created})
	}
	return entries, rows.Err()
}
