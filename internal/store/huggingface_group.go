// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// hfGroupOwner returns the member that owns a Hub repository in a group: its
// explicit namespace owner, or else the first member holding any commit of
// it, whatever that commit's state. A denied or deleted commit still holds
// the repository, so a lower member never substitutes its content (ADR 0111).
//
// Only hosted members own repositories here: a proxy member is consulted, by
// the server, only for repositories no hosted member holds, so a remote never
// shadows a private one.
func hfGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, prefix string) (string, error) {
	for _, member := range MembersForPath(group, prefix) {
		if sources[member].Mode != "hosted" {
			continue
		}
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, prefix+"commits/", HFCommitMedia).Scan(&holds); err != nil {
			return "", err
		}
		if holds {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// HFGroupRevision resolves a revision of one Hub repository from its owner
// under the group's and the owner's review policy and the reader's grants.
func (s *Store) HFGroupRevision(ctx context.Context, i Identity, group, kind, id, revision string, groupRevision int64) (HFRevision, Repository, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok {
		return HFRevision{}, Repository{}, ErrNotFound
	}
	var out HFRevision
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, HuggingFaceFormat, groupRevision, true)
		if err != nil {
			return err
		}
		name, err := hfGroupOwner(ctx, tx, i, g, sources, prefix)
		if err != nil {
			return err
		}
		owner = sources[name]
		out, err = hfRevision(ctx, tx, owner, prefix, revision, g.RequireReview || owner.RequireReview)
		return err
	})
	return out, owner, err
}

// HFGroupObject reads one object of a Hub repository from its current owner
// under the group's and the owner's review policy.
func (s *Store) HFGroupObject(ctx context.Context, i Identity, group, kind, id, sha string, groupRevision int64) (Artifact, Repository, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok || !uploadDigest.MatchString(sha) {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var object Artifact
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, HuggingFaceFormat, groupRevision, true)
		if err != nil {
			return err
		}
		name, err := hfGroupOwner(ctx, tx, i, g, sources, prefix)
		if err != nil {
			return err
		}
		owner = sources[name]
		object, err = readArtifact(ctx, tx, name, HFObjectPath(prefix, sha), g.RequireReview || owner.RequireReview, repositoryReadBudget(owner))
		if err != nil {
			return err
		}
		return ValidateHFArtifact(object)
	})
	return object, owner, err
}

// HFGroupRoute reports whether a hosted member of a Hugging Face group holds
// a Hub repository, and lists the group's proxy members in member order,
// each read under the requester's own grant.
func (s *Store) HFGroupRoute(ctx context.Context, i Identity, group, kind, id string, groupRevision int64) (bool, []Repository, error) {
	prefix, ok := HFPrefix(kind, id)
	if !ok {
		return false, nil, ErrNotFound
	}
	owned := false
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, HuggingFaceFormat, groupRevision, true)
		if err != nil {
			return err
		}
		if _, err := hfGroupOwner(ctx, tx, i, g, sources, prefix); err == nil {
			owned = true
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		// A namespace owner confines the repository to one member, so a
		// name pinned to a hosted member never falls through to a proxy.
		for _, member := range MembersForPath(g, prefix) {
			if sources[member].Mode == "proxy" {
				proxies = append(proxies, sources[member])
			}
		}
		return nil
	})
	return owned, proxies, err
}
