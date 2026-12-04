// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/swiftpkg"
	"github.com/jackc/pgx/v5"
)

const SwiftFormat = "swift"
const SwiftMedia = "application/zip"
const swiftMetadataLimit = 2 << 20

// SwiftRelease is the registry view of one published source archive. ID keeps
// the identifier as first published; lookups compare without case.
type SwiftRelease struct {
	ID        string              `json:"id"`
	Version   string              `json:"version"`
	Manifests []swiftpkg.Manifest `json:"manifests"`
	Metadata  *swiftpkg.Metadata  `json:"metadata,omitempty"`
	Validated bool                `json:"archive_validated"`
}

// SwiftReleaseEntry is one current, consumable release in a listing.
type SwiftReleaseEntry struct {
	Version string
	Digest  string
	Created time.Time
}

func ValidateSwiftArtifact(a Artifact) (SwiftRelease, error) {
	key, version, ok := swiftpkg.ParseArchivePath(a.Path)
	var release SwiftRelease
	if !ok || a.MediaType != SwiftMedia || a.Size < 22 || a.Size > swiftpkg.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > swiftMetadataLimit || json.Unmarshal(a.Metadata, &release) != nil || !release.Validated || release.Version != version ||
		len(release.Manifests) == 0 || release.Manifests[0].SwiftVersion != "" || (release.Metadata != nil && !release.Metadata.Valid()) {
		return SwiftRelease{}, ErrConflict
	}
	scope, name, split := strings.Cut(release.ID, ".")
	id, valid := swiftpkg.ParseIdentity(scope, name)
	if !split || !valid || id.Key() != key.Key() {
		return SwiftRelease{}, ErrConflict
	}
	return release, nil
}

func (s *Store) PublishSwift(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateSwiftArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "swift.release.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != SwiftFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

const swiftCurrent = `FROM cratectl.artifacts a ` + decisionJoin + nativeLifecycleJoin + `
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')`

// swiftSource reads a hosted or proxy Swift repository whose stored
// releases a listing or lookup reads: a proxy's are its cached releases.
func swiftSource(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return r, err
	}
	if r.Format != SwiftFormat || r.Mode != "hosted" && r.Mode != "proxy" {
		return r, ErrConflict
	}
	return r, nil
}

// SwiftReleases lists every current release of one package the caller may
// consume, in one snapshot: denied, deleted and unapproved bytes are omitted.
func (s *Store) SwiftReleases(ctx context.Context, i Identity, repo string, id swiftpkg.Identity, limit int) ([]SwiftReleaseEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 10000)
	var entries []SwiftReleaseEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := swiftSource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entries, err = swiftReleasesInTx(ctx, tx, repo, r.RequireReview, id, limit)
		return err
	})
	return entries, err
}

// swiftReleasesInTx lists one hosted repository's consumable releases of a
// package: denied, deleted and, under review, unapproved bytes are omitted.
func swiftReleasesInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, id swiftpkg.Identity, limit int) ([]SwiftReleaseEntry, error) {
	rows, err := tx.Query(ctx, `SELECT left(a.path,300),left(a.digest,65),a.created_at `+swiftCurrent+`
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, SwiftMedia, review,
		swiftpkg.ArchiveDirectory+id.Key()+"/", limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []SwiftReleaseEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		var path string
		var entry SwiftReleaseEntry
		if err := rows.Scan(&path, &entry.Digest, &entry.Created); err != nil {
			return nil, err
		}
		key, version, ok := swiftpkg.ParseArchivePath(path)
		if !ok || key.Key() != id.Key() || !uploadDigest.MatchString(entry.Digest) {
			return nil, ErrConflict
		}
		entry.Version = version
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// SwiftIdentifiers maps a source repository URL to the identifiers of current
// releases that declared it in their publisher metadata.
func (s *Store) SwiftIdentifiers(ctx context.Context, i Identity, repo, sourceURL string, limit int) ([]string, error) {
	var identifiers []string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		identifiers = identifiers[:0]
		r, err := swiftSource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT lower(a.metadata->>'id') `+swiftCurrent+`
 AND jsonb_typeof(a.metadata->'metadata'->'repositoryURLs')='array' AND a.metadata->'metadata'->'repositoryURLs' ? $4
 ORDER BY 1 LIMIT $5`, repo, SwiftMedia, r.RequireReview, sourceURL, min(max(limit, 1), 100)+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if len(identifiers) == min(max(limit, 1), 100) {
				return ErrMetadataLimit
			}
			identifiers = append(identifiers, id)
		}
		return rows.Err()
	})
	return identifiers, err
}
