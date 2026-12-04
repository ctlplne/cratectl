// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"ctlplne.dev/cratectl/internal/galaxy"
	"github.com/jackc/pgx/v5"
)

// AnsibleGroupKey is the namespace-owner key of one collection: NS/NAME/. An
// owner prefix NS/ selects a whole namespace.
func AnsibleGroupKey(namespace, name string) string { return namespace + "/" + name + "/" }

// ansibleGroupOwner returns the member that owns a collection in an Ansible
// group: its explicit namespace owner, or else the first member retaining any
// version of it. A denied or deleted version still retains the collection, so
// a lower member never substitutes different bytes (ADR 0096).
func ansibleGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, namespace, name string) (string, error) {
	for _, member := range MembersForPath(group, AnsibleGroupKey(namespace, name)) {
		var retains bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, galaxy.Directory+namespace+"-"+name+"-", AnsibleCollectionMedia).Scan(&retains); err != nil {
			return "", err
		}
		if retains {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// AnsibleGroupVersions lists the owner's consumable versions of one
// collection under the group's and the owner's review policy.
func (s *Store) AnsibleGroupVersions(ctx context.Context, i Identity, repo, namespace, name string, revision int64, limit int) ([]AnsibleEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	if !galaxy.ValidName(namespace) || !galaxy.ValidName(name) {
		return nil, ErrNotFound
	}
	var entries []AnsibleEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, AnsibleFormat, revision)
		if err != nil {
			return err
		}
		owner, err := ansibleGroupOwner(ctx, tx, i, group, namespace, name)
		if err != nil {
			return err
		}
		entries, err = ansibleCollectionsInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview,
			galaxy.Directory+namespace+"-"+name+"-", limit)
		return err
	})
	return entries, err
}

// AnsibleGroupArtifact binds a pinned group locator to the collection's
// current owner, current group and member policy, and the exact advertised
// digest.
func (s *Store) AnsibleGroupArtifact(ctx context.Context, i Identity, repo, request string, revision int64) (Artifact, Repository, error) {
	namespace, name, version, digest, valid := galaxy.ParsePinnedPath(request)
	if !valid {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, AnsibleFormat, revision)
		if err != nil {
			return err
		}
		owner, err := ansibleGroupOwner(ctx, tx, i, group, namespace, name)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = ansibleMetadataLimit
		file, err = readArtifact(ctx, tx, owner, galaxy.ArtifactPath(namespace, name, version), group.RequireReview || selected.RequireReview, budget)
		if err != nil {
			return err
		}
		if file.Digest != digest {
			return ErrConflict
		}
		_, err = ValidateAnsibleArtifact(file)
		return err
	})
	return file, selected, err
}
