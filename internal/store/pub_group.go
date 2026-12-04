// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"ctlplne.dev/cratectl/internal/pubpkg"
	"github.com/jackc/pgx/v5"
)

// pubGroupOwner returns the member that owns a package name in a Pub group:
// its explicit namespace owner, or else the first member retaining any
// version of it. A denied or deleted version still retains the name, so a
// lower member never substitutes different bytes (ADR 0094).
func pubGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, name string) (string, error) {
	for _, member := range MembersForPath(group, name+"/") {
		var retains bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, pubpkg.ArchiveDirectory+name+"/versions/", PubArchiveMedia).Scan(&retains); err != nil {
			return "", err
		}
		if retains {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// PubGroupVersions lists the owner's consumable versions of one package
// under the group's and the owner's review policy.
func (s *Store) PubGroupVersions(ctx context.Context, i Identity, repo, name string, revision int64, limit int) ([]PubEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	if !pubpkg.ValidName(name) {
		return nil, ErrNotFound
	}
	limit = min(limit, 50000)
	var entries []PubEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, PubFormat, revision)
		if err != nil {
			return err
		}
		owner, err := pubGroupOwner(ctx, tx, i, group, name)
		if err != nil {
			return err
		}
		entries, err = pubVersionsInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, pubpkg.ArchiveDirectory+name+"/versions/", limit)
		return err
	})
	return entries, err
}

// PubGroupArtifact binds a pinned group locator to the package name's current
// owner, current group and member policy, and the exact advertised digest.
func (s *Store) PubGroupArtifact(ctx context.Context, i Identity, repo, request string, revision int64) (Artifact, Repository, error) {
	name, version, digest, valid := pubpkg.ParsePinnedPath(request)
	if !valid {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, PubFormat, revision)
		if err != nil {
			return err
		}
		owner, err := pubGroupOwner(ctx, tx, i, group, name)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = pubMetadataLimit
		file, err = readArtifact(ctx, tx, owner, pubpkg.ArchivePath(name, version), group.RequireReview || selected.RequireReview, budget)
		if err != nil {
			return err
		}
		if file.Digest != digest {
			return ErrConflict
		}
		_, err = ValidatePubArtifact(file)
		return err
	})
	return file, selected, err
}
