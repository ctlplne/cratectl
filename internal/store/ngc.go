// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/ngc"
	"github.com/jackc/pgx/v5"
)

// NVIDIA NIM repositories (ADR 0235) answer the NGC model download API. A
// hosted version is a manifest over objects uploaded to the same model. A
// proxy keeps an upstream listing and each file it fetched.
const (
	NGCFormat        = "nvidia"
	NGCObjectMedia   = "application/octet-stream"
	NGCManifestMedia = "application/vnd.cratectl.ngc-manifest+json"
	ngcMetadataLimit = 2 * ngc.MaxManifestBytes
)

// ErrNGCMissing reports a manifest that names bytes its publisher did not
// upload to the same model.
var ErrNGCMissing = errors.New("the manifest names a file that was not uploaded")

// ValidateNGCManifest checks that a stored manifest is canonical, at its
// version's path, and of the kind its repository keeps.
func ValidateNGCManifest(a Artifact, remote bool) (ngc.Manifest, error) {
	if a.MediaType != NGCManifestMedia || a.Size < 1 || a.Size > ngc.MaxManifestBytes || len(a.Metadata) > ngcMetadataLimit {
		return ngc.Manifest{}, ErrConflict
	}
	m, err := ngc.Decode(a.Metadata)
	if err != nil || m.Remote != remote {
		return ngc.Manifest{}, ErrConflict
	}
	data, err := ngc.Encode(m)
	if err != nil || crypt.Digest(data) != a.Digest || int64(len(data)) != a.Size || a.Path != m.ManifestPath() {
		return ngc.Manifest{}, ErrConflict
	}
	return m, nil
}

// ValidateNGCArtifact accepts a manifest, a hosted object, or a file a proxy
// cached at its version's path.
func ValidateNGCArtifact(a Artifact, proxy bool) error {
	if a.MediaType == NGCManifestMedia {
		_, err := ValidateNGCManifest(a, proxy)
		return err
	}
	if a.MediaType != NGCObjectMedia || a.Size < 0 || !uploadDigest.MatchString(a.Digest) {
		return ErrConflict
	}
	if proxy {
		if _, file, ok := ngc.ParseVersionPath(a.Path); !ok || file == "" {
			return ErrConflict
		}
		return nil
	}
	if sha, ok := ngc.ParseObjectPath(a.Path); !ok || sha != a.Digest {
		return ErrConflict
	}
	return nil
}

func ngcObjectPaths(m ngc.Manifest) map[string]int64 {
	out := map[string]int64{}
	for sha, size := range m.Objects() {
		out[m.ObjectPath(sha)] = size
	}
	return out
}

func ngcHosted(ctx context.Context, tx pgx.Tx, i Identity, repo string) error {
	r, err := repositoryInTx(ctx, tx, i, repo, "write")
	if err == nil && (r.Format != NGCFormat || r.Mode != "hosted") {
		err = ErrConflict
	}
	return err
}

func (s *Store) PublishNGCObject(ctx context.Context, i Identity, repo string, a Artifact) error {
	if a.MediaType != NGCObjectMedia || ValidateNGCArtifact(a, false) != nil {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "nvidia.object.uploaded", func(tx pgx.Tx) (any, int, error) {
		if err := ngcHosted(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// PublishNGCVersion commits a manifest once every file it names was uploaded.
func (s *Store) PublishNGCVersion(ctx context.Context, i Identity, repo string, a Artifact) error {
	m, err := ValidateNGCManifest(a, false)
	if err != nil {
		return err
	}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "nvidia.version.published", func(tx pgx.Tx) (any, int, error) {
		if err := ngcHosted(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
		stored, err := objectsStored(ctx, tx, repo, ngcObjectPaths(m), "TRUE")
		if err != nil {
			return nil, 0, err
		}
		if !stored {
			return nil, 0, ErrNGCMissing
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "name": m.FullName(), "version": m.Version}, 201, nil
	})
	return err
}

// ngcSource selects the repository that serves a model: a hosted repository
// itself, or a group's first member that ever published it, whatever policy
// hides there.
func ngcSource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository, m ngc.Model) (Repository, bool, error) {
	if repo.Mode != "group" {
		r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
		if err == nil && (r.Format != NGCFormat || r.Mode != "hosted" || r.SourceRevision != repo.SourceRevision) {
			err = ErrSourceChanged
		}
		return r, r.RequireReview, err
	}
	g, sources, err := groupInTx(ctx, tx, i, repo.Name, NGCFormat, repo.SourceRevision, false)
	if err != nil {
		return Repository{}, false, err
	}
	for _, member := range MembersForPath(g, m.Prefix()) {
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) AND media_type=$3)`,
			member, m.Prefix()+"versions/", NGCManifestMedia).Scan(&holds); err != nil {
			return Repository{}, false, err
		}
		if holds {
			return sources[member], g.RequireReview || sources[member].RequireReview, nil
		}
	}
	return Repository{}, false, ErrNotFound
}

// NGCVersion reads a version whose manifest and every file current policy
// lets the caller download, and one of its files when file is set. One
// withheld file withholds the version.
func (s *Store) NGCVersion(ctx context.Context, i Identity, repo Repository, model ngc.Model, file string) (Artifact, ngc.Manifest, Repository, error) {
	var a Artifact
	var m ngc.Manifest
	var source Repository
	if !model.Valid() {
		return a, m, source, ErrNotFound
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var review bool
		var err error
		if source, review, err = ngcSource(ctx, tx, i, repo, model); err != nil {
			return err
		}
		budget := repositoryReadBudget(source)
		budget.sqlMetadataBytes = ngcMetadataLimit
		if a, err = readArtifact(ctx, tx, source.Name, model.ManifestPath(), review, budget); err != nil {
			return err
		}
		if m, err = ValidateNGCManifest(a, false); err != nil {
			return err
		}
		complete, err := objectsStored(ctx, tx, source.Name, ngcObjectPaths(m), admittedObjects(review))
		if err != nil {
			return err
		}
		if !complete {
			return ErrDenied
		}
		if file == "" {
			return nil
		}
		f, ok := m.Find(file)
		if !ok {
			return ErrNotFound
		}
		a, err = readArtifact(ctx, tx, source.Name, model.ObjectPath(f.SHA256), review, repositoryReadBudget(source))
		return err
	})
	return a, m, source, err
}
