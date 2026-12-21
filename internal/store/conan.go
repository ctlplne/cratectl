// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"maps"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
	"github.com/jackc/pgx/v5"
)

const ConanFormat = "conan"
const ConanTextMedia = "text/plain; charset=utf-8"
const ConanArchiveMedia = "application/gzip"
const ConanMetadataMedia = "application/octet-stream"

// conanMediaTypes are the stored media types of every revision file.
var conanMediaTypes = []string{ConanTextMedia, ConanArchiveMedia, ConanMetadataMedia}

const conanMetadataLimit = 4096

// ConanFile is the registry view of one stored revision file. A manifest
// records the digest of every other file of its revision, which it bound.
type ConanFile struct {
	Validated bool              `json:"validated"`
	Revision  map[string]string `json:"revision_files,omitempty"`
}

// ConanEntry is one current, consumable repository file.
type ConanEntry struct {
	Location conanpkg.Location
	File     ConanFile
	Digest   string
	Size     int64
	Created  time.Time
	Path     string
}

// ConanMedia is the stored media type of a revision file.
func ConanMedia(file string) string {
	if file == conanpkg.ExportArchive || file == conanpkg.SourcesArchive || file == conanpkg.PackageArchive {
		return ConanArchiveMedia
	}
	if conanpkg.IsMetadata(file) {
		return ConanMetadataMedia
	}
	return ConanTextMedia
}

func ValidateConanArtifact(a Artifact) (conanpkg.Location, ConanFile, error) {
	var f ConanFile
	l, ok := conanpkg.ParsePath(a.Path)
	limit := conanpkg.MaxTextBytes
	switch ConanMedia(l.File) {
	case ConanArchiveMedia:
		limit = conanpkg.MaxArchiveBytes
	case ConanMetadataMedia:
		limit = conanpkg.MaxMetadataBytes
	}
	if !ok || a.MediaType != ConanMedia(l.File) || a.Size < 0 || a.Size > limit || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > conanMetadataLimit || json.Unmarshal(a.Metadata, &f) != nil || !f.Validated ||
		(l.File == conanpkg.ManifestFile) != (f.Revision != nil) {
		return conanpkg.Location{}, ConanFile{}, ErrConflict
	}
	allowed := conanpkg.RecipeFiles
	if l.PackageID != "" {
		allowed = conanpkg.PackageFiles
	}
	for name, digest := range f.Revision {
		if name == conanpkg.ManifestFile || !slices.Contains(allowed, name) || !uploadDigest.MatchString(digest) {
			return conanpkg.Location{}, ConanFile{}, ErrConflict
		}
	}
	return l, f, nil
}

// PublishConanFile commits one inspected revision file through the mutation
// journal. A manifest completes its revision: every file it bound must
// already be stored with the digest it was verified against. A file never
// changes: identical bytes are accepted again and different bytes conflict.
func (s *Store) PublishConanFile(ctx context.Context, i Identity, repo string, a Artifact) error {
	l, f, err := ValidateConanArtifact(a)
	if err != nil {
		return err
	}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "conan.file.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != ConanFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		for _, name := range slices.Sorted(maps.Keys(f.Revision)) {
			sibling := conanpkg.RecipePath(l.Reference, l.Revision, name)
			if l.PackageID != "" {
				sibling = conanpkg.PackagePath(l.Reference, l.Revision, l.PackageID, l.PackageRevision, name)
			}
			var digest string
			if err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, sibling).Scan(&digest); err != nil || digest != f.Revision[name] {
				return nil, 0, ErrConflict
			}
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// ConanFiles lists the current files under a stored path prefix that the
// caller may consume, in one snapshot: denied, deleted and unapproved bytes
// are omitted. A proxy lists its cached revision files.
func (s *Store) ConanFiles(ctx context.Context, i Identity, repo, prefix string, limit int) ([]ConanEntry, error) {
	if limit < 1 || len(prefix) < len(conanpkg.Directory) || prefix[:len(conanpkg.Directory)] != conanpkg.Directory {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []ConanEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ConanFormat || r.Mode != "hosted" && r.Mode != "proxy" {
			return ErrConflict
		}
		entries, err = conanFilesInTx(ctx, tx, repo, r.RequireReview, prefix, limit)
		return err
	})
	return entries, err
}

// conanFilesInTx lists one hosted repository's current consumable files under
// a path prefix, failing rather than truncating past limit.
func conanFilesInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, prefix string, limit int) ([]ConanEntry, error) {
	return conanFilesMatching(ctx, tx, repo, review, prefix, nil, limit)
}

// An exact path set restricts dependency checks to a single page of
// revisions. Both queries apply the same lifecycle, review and file rules.
func conanFilesMatching(ctx context.Context, tx pgx.Tx, repo string, review bool, prefix string, paths []string, limit int) ([]ConanEntry, error) {
	predicate := "starts_with(a.path,$4)"
	var match any = prefix
	if paths != nil {
		predicate, match = "a.path=ANY($4)", paths
	}
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	rows, err := tx.Query(ctx, `SELECT left(a.path,2049),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=ANY($2) AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND `+predicate+` ORDER BY a.path COLLATE "C" LIMIT $5`, repo, conanMediaTypes, review, match, limit+1, conanMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []ConanEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		var a Artifact
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
			return nil, err
		}
		l, f, err := ValidateConanArtifact(a)
		if err != nil {
			return nil, err
		}
		entries = append(entries, ConanEntry{Location: l, File: f, Digest: a.Digest, Size: a.Size, Created: created, Path: a.Path})
	}
	return entries, rows.Err()
}

// ConanRecipePage lists, in path order after `after`, a hosted or proxy
// repository's consumable recipe files under prefix; package files are left
// out. It returns at most limit files and whether more remain, so search
// pages through a repository instead of failing past one bounded listing.
func (s *Store) ConanRecipePage(ctx context.Context, i Identity, repo, prefix, after string, limit int) ([]ConanEntry, bool, error) {
	if limit < 1 || len(prefix) < len(conanpkg.Directory) || prefix[:len(conanpkg.Directory)] != conanpkg.Directory {
		return nil, false, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []ConanEntry
	more := false
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ConanFormat || r.Mode != "hosted" && r.Mode != "proxy" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,2049),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=ANY($2) AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) AND a.path COLLATE "C">$7 AND strpos(a.path,'/packages/')=0
 ORDER BY a.path COLLATE "C" LIMIT $5`, repo, conanMediaTypes, r.RequireReview, prefix, limit+1, conanMetadataLimit, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		entries = entries[:0]
		for rows.Next() {
			if len(entries) == limit {
				more = true
				break
			}
			var a Artifact
			var created time.Time
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
				return err
			}
			l, f, err := ValidateConanArtifact(a)
			if err != nil {
				return err
			}
			entries = append(entries, ConanEntry{Location: l, File: f, Digest: a.Digest, Size: a.Size, Created: created, Path: a.Path})
		}
		return rows.Err()
	})
	return entries, more, err
}

// MaxConanRemovedFiles bounds the files one conan remove withdraws.
const MaxConanRemovedFiles = 10000

// RemoveConanFiles withdraws, through the artifact lifecycle, every current
// file of a hosted Conan repository under one stored prefix: a reference, a
// recipe revision, its packages, one package or one package revision, as
// conan remove names them. Each file is soft-deleted with its digest and
// revision checked, journaled and restorable within retention; a held file
// refuses the whole removal. Writers only.
func (s *Store) RemoveConanFiles(ctx context.Context, i Identity, repo, prefix string) (int, error) {
	if _, ok := strings.CutPrefix(prefix, conanpkg.Directory); !ok || !strings.HasSuffix(prefix, "/") {
		return 0, ErrNotFound
	}
	removed := 0
	_, err := s.MutateRepository(ctx, i, repo, "", "", "conan.files.removed", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != ConanFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		type stored struct{ path, digest string }
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest FROM cratectl.artifacts a `+nativeLifecycleJoin+`
WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=ANY($3) AND NOT COALESCE(nl.deleted,false) ORDER BY a.path COLLATE "C" LIMIT $4`,
			repo, prefix, conanMediaTypes, MaxConanRemovedFiles+1)
		if err != nil {
			return nil, 0, err
		}
		files, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (stored, error) {
			var f stored
			return f, row.Scan(&f.path, &f.digest)
		})
		if err != nil {
			return nil, 0, err
		}
		if len(files) == 0 {
			return nil, 0, ErrNotFound
		}
		if len(files) > MaxConanRemovedFiles {
			return nil, 0, ErrMetadataLimit
		}
		for _, f := range files {
			state, err := artifactStateInTx(ctx, tx, repo, f.path)
			if err != nil {
				return nil, 0, err
			}
			if state.Held {
				return nil, 0, ErrHeld
			}
			if _, _, err := changeArtifactState(ctx, tx, i, repo, ArtifactStateRequest{Path: f.path, Digest: f.digest, ExpectedRevision: state.Revision,
				Action: "delete", Reason: "native conan remove"}, MaxConanRemovedFiles, nil); err != nil {
				return nil, 0, err
			}
		}
		removed = len(files)
		return map[string]any{"repository": repo, "prefix": prefix, "removed": removed}, 200, nil
	})
	return removed, err
}
