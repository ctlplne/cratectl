// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/vcs"
)

// A release names a VCS tag by its reference (ADR 0183). The objects the tag
// reaches, up to its whole history, are its closure. They could outgrow the
// manifest, so the release records them beside it, one row per object,
// which keeps their bytes. The tag's manifest entry records how many there
// are and their digest, and promotion copies them, checked against both,
// with the tag.

// ReleaseClosure is what a VCS tag's manifest entry records of its closure:
// how many objects, and the SHA-256 of one "PATH DIGEST\n" line per object
// in path order.
type ReleaseClosure struct {
	Objects int    `json:"objects"`
	Digest  string `json:"digest"`
}

// MaxReleaseClosureObjects bounds the closure objects one release records,
// as a push's objects are bounded.
const MaxReleaseClosureObjects = vcs.MaxObjects

// releaseObjectBatch bounds one query's paths.
const releaseObjectBatch = 4096

// releaseVCSTag accepts a VCS tag's reference. Objects come with their tag.
func releaseVCSTag(_ context.Context, a Artifact) error {
	if err := ValidateVCSArtifact(a); err != nil {
		return err
	}
	_, rest, _ := vcs.Split(a.Path)
	if _, ok := vcs.TagName(rest); !ok {
		return ErrConflict
	}
	return nil
}

// closureDigest is a closure's record from its objects in path order.
func closureDigest(objects []ReleaseArtifact) ReleaseClosure {
	return ReleaseClosure{Objects: len(objects), Digest: crypt.Digest(ReleaseClosureListing(objects))}
}

// ReleaseClosureListing is the text a closure's digest covers: one
// "PATH DIGEST" line per object, in path order. A release bundle carries it
// beside the tag (ADR 0186).
func ReleaseClosureListing(objects []ReleaseArtifact) []byte {
	var b strings.Builder
	for _, o := range objects {
		b.WriteString(o.Path + " " + o.Digest + "\n")
	}
	return []byte(b.String())
}

// VCSObjects reads stored objects of a VCS repository by name, as the caller
// under current policy: an object deleted, denied, awaiting review in a
// repository that requires it, or cached under an earlier proxy source is
// absent from the result.
func (s *Store) VCSObjects(ctx context.Context, i Identity, repo, name string, ids []string) (map[string]Artifact, error) {
	if len(ids) > releaseObjectBatch {
		return nil, ErrMetadataLimit
	}
	paths := make([]string, 0, len(ids))
	for _, id := range ids {
		if vcs.ValidID(id) {
			paths = append(paths, vcs.ObjectPath(name, id))
		}
	}
	out := map[string]Artifact{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != VCSFormat || r.Mode == "group" {
			return ErrConflict
		}
		found, err := vcsObjectsInTx(ctx, tx, r, paths)
		for _, a := range found {
			_, rest, _ := vcs.Split(a.Path)
			id, _ := vcs.ObjectID(rest)
			out[id] = a
		}
		return err
	})
	return out, err
}

// vcsObjectsInTx reads the consumable stored objects at paths, by path.
func vcsObjectsInTx(ctx context.Context, tx pgx.Tx, r Repository, paths []string) (map[string]Artifact, error) {
	out := map[string]Artifact{}
	for start := 0; start < len(paths); start += releaseObjectBatch {
		batch := paths[start:min(start+releaseObjectBatch, len(paths))]
		rows, err := tx.Query(ctx, `SELECT `+artifactColumns+` FROM cratectl.artifacts a `+decisionJoin+` WHERE a.repository=$1 AND a.path=ANY($2) AND a.media_type=$3
 AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE l.repository=a.repository AND l.path=a.path AND l.deleted)`, r.Name, batch, VCSObjectMedia)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var a Artifact
			if err := scanArtifact(rows, &a); err != nil {
				rows.Close()
				return nil, err
			}
			if a.Decision == "denied" || (r.RequireReview && a.Decision != "allowed") || (r.Mode == "proxy" && a.SourceRevision != r.SourceRevision) ||
				ValidateVCSArtifact(a) != nil {
				continue
			}
			out[a.Path] = a
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// releaseClosureInTx checks the closure the server derived for a VCS tag's
// manifest entry: every object stored under the tag's git repository, at
// the digest given, and consumable under current policy. It returns the
// objects in path order and their record.
func releaseClosureInTx(ctx context.Context, tx pgx.Tx, i Identity, a ReleaseArtifact) ([]ReleaseArtifact, ReleaseClosure, error) {
	name, _, _ := vcs.Split(a.Path)
	objects := slices.Clone(a.ClosureObjects)
	if len(objects) == 0 || len(objects) > MaxReleaseClosureObjects {
		return nil, ReleaseClosure{}, fmt.Errorf("%w: %s/%s needs its closure of at most %d objects", ErrConflict, a.Repository, a.Path, MaxReleaseClosureObjects)
	}
	slices.SortFunc(objects, func(x, y ReleaseArtifact) int { return strings.Compare(x.Path, y.Path) })
	paths := make([]string, len(objects))
	for n, o := range objects {
		object, rest, ok := vcs.Split(o.Path)
		if _, isObject := vcs.ObjectID(rest); !ok || !isObject || object != name || (n > 0 && objects[n-1].Path == o.Path) {
			return nil, ReleaseClosure{}, fmt.Errorf("%w: %s is not an object of %s", ErrConflict, o.Path, name)
		}
		paths[n] = o.Path
	}
	r, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
	if err != nil {
		return nil, ReleaseClosure{}, err
	}
	stored, err := vcsObjectsInTx(ctx, tx, r, paths)
	if err != nil {
		return nil, ReleaseClosure{}, err
	}
	for n, o := range objects {
		got, ok := stored[o.Path]
		if !ok {
			return nil, ReleaseClosure{}, fmt.Errorf("%w: %s/%s, which %s reaches, is missing or not consumable", ErrConflict, a.Repository, o.Path, a.Path)
		}
		if got.Digest != o.Digest || got.Size != o.Size {
			return nil, ReleaseClosure{}, fmt.Errorf("%w: %s/%s changed while the release was recorded", ErrConflict, a.Repository, o.Path)
		}
		objects[n] = ReleaseArtifact{Repository: a.Repository, Path: o.Path, Digest: got.Digest, Size: got.Size}
	}
	return objects, closureDigest(objects), nil
}

// releaseClosureRowsInTx reads a manifest entry's recorded closure objects
// in path order.
func releaseClosureRowsInTx(ctx context.Context, tx pgx.Tx, release Release, entry ReleaseArtifact) ([]ReleaseArtifact, error) {
	rows, err := tx.Query(ctx, `SELECT repository,path,digest,size FROM cratectl.release_closure_objects WHERE name=$1 AND version=$2 AND repository=$3 AND entry=$4 LIMIT $5`,
		release.Name, release.Version, entry.Repository, entry.Path, MaxReleaseClosureObjects+1)
	if err != nil {
		return nil, err
	}
	recorded, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ReleaseArtifact, error) {
		var o ReleaseArtifact
		return o, row.Scan(&o.Repository, &o.Path, &o.Digest, &o.Size)
	})
	// Sorted here, in byte order, rather than by the database's collation.
	slices.SortFunc(recorded, func(x, y ReleaseArtifact) int { return strings.Compare(x.Path, y.Path) })
	return recorded, err
}

// insertReleaseClosureInTx records a manifest entry's closure objects.
func insertReleaseClosureInTx(ctx context.Context, tx pgx.Tx, i Identity, name, version string, entry ReleaseArtifact, objects []ReleaseArtifact) error {
	for start := 0; start < len(objects); start += releaseObjectBatch {
		batch := objects[start:min(start+releaseObjectBatch, len(objects))]
		paths, digests, sizes := make([]string, len(batch)), make([]string, len(batch)), make([]int64, len(batch))
		for n, o := range batch {
			paths[n], digests[n], sizes[n] = o.Path, o.Digest, o.Size
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.release_closure_objects(tenant,name,version,repository,entry,path,digest,size)
 SELECT $1,$2,$3,$4,$5,o.path,o.digest,o.size FROM unnest($6::text[],$7::text[],$8::bigint[]) AS o(path,digest,size)`,
			i.Tenant, name, version, entry.Repository, entry.Path, paths, digests, sizes); err != nil {
			return err
		}
	}
	return nil
}

// releaseClosureObjectsInTx reads a VCS tag entry's recorded closure for
// promotion: the rows must still match the entry's record, and each object
// must still be stored, at the recorded digest, and consumable under
// current policy. It returns the source's objects in path order.
func releaseClosureObjectsInTx(ctx context.Context, tx pgx.Tx, i Identity, release Release, entry ReleaseArtifact) ([]Artifact, error) {
	recorded, err := releaseClosureRowsInTx(ctx, tx, release, entry)
	if err != nil {
		return nil, err
	}
	if entry.Closure == nil || closureDigest(recorded) != *entry.Closure {
		return nil, fmt.Errorf("%w: %s/%s's closure differs from its record", ErrReleaseDenied, entry.Repository, entry.Path)
	}
	r, err := repositoryInTx(ctx, tx, i, entry.Repository, "read")
	if err != nil {
		return nil, err
	}
	paths := make([]string, len(recorded))
	for n, o := range recorded {
		paths[n] = o.Path
	}
	stored, err := vcsObjectsInTx(ctx, tx, r, paths)
	if err != nil {
		return nil, err
	}
	out := make([]Artifact, len(recorded))
	for n, o := range recorded {
		got, ok := stored[o.Path]
		if !ok || got.Digest != o.Digest || got.Size != o.Size {
			return nil, fmt.Errorf("%w: %s/%s, which %s reaches, is missing, changed or not consumable", ErrReleaseDenied, o.Repository, o.Path, entry.Path)
		}
		out[n] = Artifact{Path: got.Path, Digest: got.Digest, Size: got.Size, MediaType: got.MediaType, Metadata: got.Metadata}
	}
	return out, nil
}
