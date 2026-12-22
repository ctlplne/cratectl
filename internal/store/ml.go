// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/mlrepo"
	"github.com/jackc/pgx/v5"
)

// Machine learning repositories (ADR 0234) hold models and datasets for a
// FrogML-compatible client. An uploaded file is an object of its own model
// or dataset and is not served. Committing a version's manifest makes every
// file it names available at once.
const (
	MLFormat        = "ml-repository"
	MLObjectMedia   = "application/octet-stream"
	MLManifestMedia = "application/vnd.cratectl.ml-manifest+json"
	mlMetadataLimit = 4 << 20
)

// ValidateMLManifest checks that a stored manifest is canonical: its metadata
// encodes to the bytes the digest names, at its version's path.
func ValidateMLManifest(a Artifact) (mlrepo.Manifest, error) {
	var m mlrepo.Manifest
	if a.MediaType != MLManifestMedia || a.Size < 1 || a.Size > mlrepo.MaxManifestBytes || len(a.Metadata) > mlMetadataLimit ||
		json.Unmarshal(a.Metadata, &m, json.RejectUnknownMembers(true)) != nil {
		return mlrepo.Manifest{}, ErrConflict
	}
	data, err := mlrepo.Encode(m)
	if err != nil || crypt.Digest(data) != a.Digest || int64(len(data)) != a.Size || a.Path != m.Entity().ManifestPath() {
		return mlrepo.Manifest{}, ErrConflict
	}
	return m, nil
}

// ValidateMLArtifact accepts a manifest or an object of a hosted repository.
func ValidateMLArtifact(a Artifact) error {
	if a.MediaType == MLManifestMedia {
		_, err := ValidateMLManifest(a)
		return err
	}
	prefix, sha, ok := strings.Cut(a.Path, "/objects/")
	folder, name, _ := strings.Cut(prefix, "/")
	if _, known := mlrepo.KindOf(folder); !ok || !known || !mlrepo.ValidName(name) || sha != a.Digest || !uploadDigest.MatchString(sha) || a.MediaType != MLObjectMedia || a.Size < 0 {
		return ErrConflict
	}
	return nil
}

// ValidateMLProxyArtifact accepts a manifest or a file at its version's path.
func ValidateMLProxyArtifact(a Artifact) error {
	if a.MediaType == MLManifestMedia {
		_, err := ValidateMLManifest(a)
		return err
	}
	if _, rest, ok := mlrepo.ParseEntity(a.Path); !ok || !strings.Contains(rest, "/") || a.MediaType != MLObjectMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	return nil
}

func mlHosted(ctx context.Context, tx pgx.Tx, i Identity, repo string) error {
	r, err := repositoryInTx(ctx, tx, i, repo, "write")
	if err != nil {
		return err
	}
	if r.Format != MLFormat || r.Mode != "hosted" {
		return ErrConflict
	}
	return nil
}

// MLVersionExists reports whether a version was ever committed, in any state.
func (s *Store) MLVersionExists(ctx context.Context, i Identity, repo string, e mlrepo.Entity) (bool, error) {
	var exists bool
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if err := mlHosted(ctx, tx, i, repo); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, e.ManifestPath()).Scan(&exists)
	})
	return exists, err
}

// MLObjectExists reports whether a writer already uploaded these bytes for
// the same model or dataset of this repository. It never looks elsewhere, so
// it tells nothing about content another repository or tenant holds.
func (s *Store) MLObjectExists(ctx context.Context, i Identity, repo string, e mlrepo.Entity, sha256 string) (bool, error) {
	var exists bool
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if err := mlHosted(ctx, tx, i, repo); err != nil {
			return err
		}
		if err := notDeletedInTx(ctx, tx, repo, e.ObjectPath(sha256)); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND digest=$3)`, repo, e.ObjectPath(sha256), sha256).Scan(&exists)
	})
	return exists, err
}

func (s *Store) PublishMLObject(ctx context.Context, i Identity, repo string, a Artifact) error {
	if err := ValidateMLArtifact(a); err != nil || a.MediaType != MLObjectMedia {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "ml.object.uploaded", func(tx pgx.Tx) (any, int, error) {
		if err := mlHosted(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// ErrMLMissing reports a manifest that names a file its publisher did not
// upload for the same model or dataset.
var ErrMLMissing = errors.New("the manifest names a file that was not uploaded")

// PublishMLVersion commits a manifest once every file it names was uploaded.
func (s *Store) PublishMLVersion(ctx context.Context, i Identity, repo string, a Artifact) error {
	m, err := ValidateMLManifest(a)
	if err != nil {
		return err
	}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "ml.version.published", func(tx pgx.Tx) (any, int, error) {
		if err := mlHosted(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
		stored, err := objectsStored(ctx, tx, repo, mlObjectPaths(m), "TRUE")
		if err != nil {
			return nil, 0, err
		}
		if !stored {
			return nil, 0, ErrMLMissing
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "type": m.Kind, "name": m.Name, "version": m.Version}, 201, nil
	})
	return err
}

func mlObjectPaths(m mlrepo.Manifest) map[string]int64 {
	out := map[string]int64{}
	for sha, size := range m.Files() {
		out[m.Entity().ObjectPath(sha)] = size
	}
	return out
}

// objectsStored reports whether every object, by path and size, is stored,
// not retired, and matches condition.
func objectsStored(ctx context.Context, tx pgx.Tx, repo string, objects map[string]int64, condition string) (bool, error) {
	paths, sizes := make([]string, 0, len(objects)), make([]int64, 0, len(objects))
	for p, size := range objects {
		paths, sizes = append(paths, p), append(sizes, size)
	}
	var found int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM unnest($2::text[],$3::bigint[]) AS want(path,size)
JOIN cratectl.artifacts a ON a.repository=$1 AND a.path=want.path AND a.size=want.size `+decisionJoin+nativeLifecycleJoin+`
WHERE NOT COALESCE(nl.deleted,false) AND `+condition, repo, paths, sizes).Scan(&found)
	return found == len(objects), err
}

// admittedObjects is the condition a served version's objects must match.
func admittedObjects(review bool) string {
	if review {
		return `COALESCE(d.decision,a.decision)='allowed'`
	}
	return `COALESCE(d.decision,a.decision)<>'denied'`
}

// mlVersion reads a version whose manifest and every file current policy
// lets the caller download. One withheld file withholds the version.
func mlVersion(ctx context.Context, tx pgx.Tx, repo Repository, e mlrepo.Entity, review bool) (Artifact, mlrepo.Manifest, error) {
	budget := repositoryReadBudget(repo)
	budget.sqlMetadataBytes = mlMetadataLimit
	a, err := readArtifact(ctx, tx, repo.Name, e.ManifestPath(), review, budget)
	if err != nil {
		return a, mlrepo.Manifest{}, err
	}
	m, err := ValidateMLManifest(a)
	if err != nil {
		return a, m, err
	}
	complete, err := objectsStored(ctx, tx, repo.Name, mlObjectPaths(m), admittedObjects(review))
	if err == nil && !complete {
		err = ErrDenied
	}
	return a, m, err
}

// mlSource selects the repository that serves e: a hosted repository itself,
// or a group's first member that ever committed a version of the same model
// or dataset. That member owns it, whatever policy hides there.
func mlSource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository, e mlrepo.Entity) (Repository, bool, error) {
	if repo.Mode != "group" {
		r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
		if err == nil && (r.Format != MLFormat || r.Mode != "hosted" || r.SourceRevision != repo.SourceRevision) {
			err = ErrSourceChanged
		}
		return r, r.RequireReview, err
	}
	g, sources, err := groupInTx(ctx, tx, i, repo.Name, MLFormat, repo.SourceRevision, false)
	if err != nil {
		return Repository{}, false, err
	}
	for _, member := range MembersForPath(g, e.Prefix()) {
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) AND media_type=$3
AND metadata->>'name'=$4 AND metadata->>'entity_type'=$5)`, member, e.Prefix(), MLManifestMedia, e.Name, e.Kind).Scan(&holds); err != nil {
			return Repository{}, false, err
		}
		if holds {
			return sources[member], g.RequireReview || sources[member].RequireReview, nil
		}
	}
	return Repository{}, false, ErrNotFound
}

// MLVersion reads one version's manifest and the repository serving it.
func (s *Store) MLVersion(ctx context.Context, i Identity, repo Repository, e mlrepo.Entity) (Artifact, mlrepo.Manifest, Repository, error) {
	if !e.Valid() {
		return Artifact{}, mlrepo.Manifest{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var m mlrepo.Manifest
	var source Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var review bool
		var err error
		if source, review, err = mlSource(ctx, tx, i, repo, e); err != nil {
			return err
		}
		a, m, err = mlVersion(ctx, tx, source, e, review)
		return err
	})
	return a, m, source, err
}

// MLFile reads one file of a version, or its manifest when slot is empty, in
// the snapshot that admits the whole version.
func (s *Store) MLFile(ctx context.Context, i Identity, repo Repository, e mlrepo.Entity, slot, file string) (Artifact, Repository, error) {
	var out Artifact
	var source Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var review bool
		var err error
		if source, review, err = mlSource(ctx, tx, i, repo, e); err != nil {
			return err
		}
		a, m, err := mlVersion(ctx, tx, source, e, review)
		if err != nil {
			return err
		}
		if slot == "" {
			out = a
			return nil
		}
		f, ok := m.Find(slot, file)
		if !ok {
			return ErrNotFound
		}
		out, err = readArtifact(ctx, tx, source.Name, e.ObjectPath(f.Checksums.SHA256), review, repositoryReadBudget(source))
		return err
	})
	return out, source, err
}
