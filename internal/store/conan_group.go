// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/conanpkg"
	"github.com/jackc/pgx/v5"
)

// ConanGroupKey is the namespace-owner key of one recipe name: NAME/.
func ConanGroupKey(name string) string { return name + "/" }

// conanRetainedNames returns the recipe names a hosted member holds any file
// of, whatever its decision, review or lifecycle state, bounded by limit.
// name restricts the scan to one recipe.
func conanRetainedNames(ctx context.Context, tx pgx.Tx, i Identity, member, name string, limit int) (map[string]bool, error) {
	prefix := conanpkg.Directory
	if name != "" {
		prefix += ConanGroupKey(name)
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT left(split_part(path,'/',2),200) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND media_type=ANY($3) AND starts_with(path,$4) LIMIT $5`,
		i.Tenant, member, conanMediaTypes, prefix, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var retained string
		if err := rows.Scan(&retained); err != nil {
			return nil, err
		}
		names[retained] = true
	}
	if len(names) > limit {
		return nil, ErrMetadataLimit
	}
	return names, rows.Err()
}

// conanGroupOwner returns the member that owns a recipe name in a Conan
// group: its explicit namespace owner, or else the first member retaining any
// file of it. A denied, unreviewed, deleted or incomplete revision still
// retains the name, so a lower member never substitutes other revisions
// (ADR 0099).
//
// Only hosted members own names here: a proxy member is consulted, by the
// server, only for recipes no hosted member holds, so a remote never shadows
// a private recipe.
func conanGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, name string) (string, error) {
	for _, member := range MembersForPath(group, ConanGroupKey(name)) {
		if sources[member].Mode != "hosted" {
			continue
		}
		names, err := conanRetainedNames(ctx, tx, i, member, name, 1)
		if err != nil {
			return "", err
		}
		if names[name] {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// conanPrefixName returns the recipe name a stored path prefix is confined
// to, or "" for the whole repository.
func conanPrefixName(prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(prefix, conanpkg.Directory)
	if !ok {
		return "", false
	}
	name, _, confined := strings.Cut(rest, "/")
	if !confined {
		return "", rest == ""
	}
	return name, name != ""
}

// ConanGroupFiles lists the current consumable files of a Conan group under
// a stored path prefix. Each recipe name's files come only from its owner,
// under the group's and the owner's review policy.
func (s *Store) ConanGroupFiles(ctx context.Context, i Identity, repo, prefix string, revision int64, limit int) ([]ConanEntry, error) {
	name, ok := conanPrefixName(prefix)
	if limit < 1 || !ok {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []ConanEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = nil
		group, sources, err := groupInTx(ctx, tx, i, repo, ConanFormat, revision, true)
		if err != nil {
			return err
		}
		if name != "" {
			owner, err := conanGroupOwner(ctx, tx, i, group, sources, name)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			entries, err = conanFilesInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, prefix, limit)
			return err
		}
		retained := make(map[string]map[string]bool, len(group.Settings.Members))
		for _, member := range group.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			if retained[member], err = conanRetainedNames(ctx, tx, i, member, "", limit); err != nil {
				return err
			}
		}
		owners := map[string]string{}
		owner := func(recipe string) string {
			if current, ok := owners[recipe]; ok {
				return current
			}
			owners[recipe] = ""
			for _, member := range MembersForPath(group, ConanGroupKey(recipe)) {
				if retained[member][recipe] {
					owners[recipe] = member
					break
				}
			}
			return owners[recipe]
		}
		for _, member := range group.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			listed, err := conanFilesInTx(ctx, tx, member, group.RequireReview || sources[member].RequireReview, prefix, limit-len(entries))
			if err != nil {
				return err
			}
			for _, entry := range listed {
				if owner(entry.Location.Reference.Name) == member {
					entries = append(entries, entry)
				}
			}
		}
		return nil
	})
	return entries, err
}

// ConanGroupArtifact reads one revision file from the member that owns its
// recipe name under current group and member policy.
func (s *Store) ConanGroupArtifact(ctx context.Context, i Identity, repo, path string, revision int64) (Artifact, Repository, error) {
	l, ok := conanpkg.ParsePath(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, ConanFormat, revision, true)
		if err != nil {
			return err
		}
		owner, err := conanGroupOwner(ctx, tx, i, group, sources, l.Reference.Name)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = conanMetadataLimit
		if a, err = readArtifact(ctx, tx, owner, path, group.RequireReview || selected.RequireReview, budget); err != nil {
			return err
		}
		visible, err := conanGroupPage(ctx, tx, owner, group.RequireReview || selected.RequireReview, []string{path})
		if err != nil {
			return err
		}
		if visible[path] != a.Digest {
			return ErrNotFound
		}
		return nil
	})
	return a, selected, err
}

// ConanGroupRoute reports whether a hosted member of a Conan group owns a
// recipe name, and lists the group's proxy members in member order, each
// read under the requester's own grant.
func (s *Store) ConanGroupRoute(ctx context.Context, i Identity, repo, name string, revision int64) (bool, []Repository, error) {
	owned := false
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, ConanFormat, revision, true)
		if err != nil {
			return err
		}
		if _, err := conanGroupOwner(ctx, tx, i, group, sources, name); err == nil {
			owned = true
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		// A namespace owner confines the name to one member, so a name
		// pinned to a hosted member never falls through to a proxy.
		for _, member := range MembersForPath(group, ConanGroupKey(name)) {
			if sources[member].Mode == "proxy" {
				proxies = append(proxies, sources[member])
			}
		}
		return nil
	})
	return owned, proxies, err
}
