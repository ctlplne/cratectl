// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/swiftpkg"
	"github.com/jackc/pgx/v5"
)

// swiftGroupCandidates bounds how many identifiers one source URL lookup may
// consider across a group's members before ownership is checked.
const swiftGroupCandidates = 256

// SwiftGroupKey is the namespace-owner key of one package: SCOPE/NAME/ in
// lowercase. An owner prefix SCOPE/ selects a whole scope.
func SwiftGroupKey(id swiftpkg.Identity) string { return id.Key() + "/" }

// ValidSwiftOwnerPrefix reports whether prefix is a canonical Swift group
// namespace-owner prefix: a lowercase SCOPE/ or SCOPE/NAME/.
func ValidSwiftOwnerPrefix(prefix string) bool {
	trimmed, ok := strings.CutSuffix(prefix, "/")
	if !ok || trimmed != strings.ToLower(trimmed) {
		return false
	}
	scope, name, named := strings.Cut(trimmed, "/")
	if !named {
		_, valid := swiftpkg.ParseIdentity(scope, "x")
		return valid
	}
	_, valid := swiftpkg.ParseIdentity(scope, name)
	return valid
}

// swiftGroupOwner returns the hosted member that owns a package identity in a
// Swift group: its explicit namespace owner, or else the first hosted member
// retaining any release of it. A denied, unreviewed or deleted release still
// retains the identity, so a lower member never substitutes other bytes (ADR
// 0103). Proxy members answer only for identities no hosted member owns.
func swiftGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, id swiftpkg.Identity) (string, error) {
	return swiftGroupRetainer(ctx, tx, i, group, sources, id, "hosted")
}

// swiftGroupRetainer returns the first member of one mode, among those the
// identity's namespace owner allows, that retains any release of it.
func swiftGroupRetainer(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, id swiftpkg.Identity, mode string) (string, error) {
	var members []string
	for _, member := range MembersForPath(group, SwiftGroupKey(id)) {
		if sources[member].Mode == mode {
			members = append(members, member)
		}
	}
	var owner string
	err := tx.QueryRow(ctx, `SELECT m.name FROM unnest($2::text[]) WITH ORDINALITY m(name,ord)
WHERE EXISTS(SELECT 1 FROM cratectl.artifacts a WHERE a.tenant=$1 AND a.repository=m.name AND starts_with(a.path,$3) AND a.media_type=$4)
ORDER BY m.ord LIMIT 1`, i.Tenant, members, swiftpkg.ArchiveDirectory+SwiftGroupKey(id), SwiftMedia).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return owner, err
}

// SwiftGroupProxies returns the proxy members that may answer for a package
// identity no hosted member owns, in member order, each carrying the group's
// review as well as its own. None is returned while a hosted member owns it.
func (s *Store) SwiftGroupProxies(ctx context.Context, i Identity, repo string, id swiftpkg.Identity, revision int64) ([]Repository, error) {
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SwiftFormat, revision, true)
		if err != nil {
			return err
		}
		if _, err := swiftGroupOwner(ctx, tx, i, group, sources, id); !errors.Is(err, ErrNotFound) {
			return err
		}
		for _, member := range MembersForPath(group, SwiftGroupKey(id)) {
			if source := sources[member]; source.Mode == "proxy" {
				source.RequireReview = source.RequireReview || group.RequireReview
				proxies = append(proxies, source)
			}
		}
		return nil
	})
	return proxies, err
}

// SwiftGroupReleases lists the owner's consumable releases of one package
// under the group's and the owner's review policy.
func (s *Store) SwiftGroupReleases(ctx context.Context, i Identity, repo string, id swiftpkg.Identity, revision int64, limit int) ([]SwiftReleaseEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 10000)
	var entries []SwiftReleaseEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SwiftFormat, revision, true)
		if err != nil {
			return err
		}
		owner, err := swiftGroupOwner(ctx, tx, i, group, sources, id)
		if err != nil {
			return err
		}
		entries, err = swiftReleasesInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, sources[owner].Settings.SignaturePolicy, id, limit)
		return err
	})
	return entries, err
}

// SwiftGroupArtifact reads one release archive of a Swift group from the
// member that owns its identity, under current group and member policy.
func (s *Store) SwiftGroupArtifact(ctx context.Context, i Identity, repo, path string, revision int64) (Artifact, Repository, error) {
	id, _, ok := swiftpkg.ParseArchivePath(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SwiftFormat, revision, true)
		if err != nil {
			return err
		}
		owner, err := swiftGroupOwner(ctx, tx, i, group, sources, id)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = swiftMetadataLimit
		a, err = readArtifact(ctx, tx, owner, path, group.RequireReview || selected.RequireReview, budget)
		return err
	})
	return a, selected, err
}

// SwiftGroupIdentifiers maps a source repository URL to the identifiers whose
// owner in the group holds a consumable release declaring it. A member that
// does not own an identifier cannot add it to the answer. For an identity no
// hosted member owns, the first proxy member caching a release of it answers
// from its cache, as a proxy's own lookup does.
func (s *Store) SwiftGroupIdentifiers(ctx context.Context, i Identity, repo, sourceURL string, revision int64, limit int) ([]string, error) {
	limit = min(max(limit, 1), 100)
	var identifiers []string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		identifiers = identifiers[:0]
		group, sources, err := groupInTx(ctx, tx, i, repo, SwiftFormat, revision, true)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT left(lower(a.metadata->>'id'),141) FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=ANY($1) AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND jsonb_typeof(a.metadata->'metadata'->'repositoryURLs')='array' AND a.metadata->'metadata'->'repositoryURLs' ? $3
 ORDER BY 1 LIMIT $4`, group.Settings.Members, SwiftMedia, sourceURL, swiftGroupCandidates+1)
		if err != nil {
			return err
		}
		candidates, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(candidates) > swiftGroupCandidates {
			return ErrMetadataLimit
		}
		for _, candidate := range candidates {
			scope, name, _ := strings.Cut(candidate, ".")
			id, valid := swiftpkg.ParseIdentity(scope, name)
			if !valid {
				return ErrConflict
			}
			owner, err := swiftGroupOwner(ctx, tx, i, group, sources, id)
			if errors.Is(err, ErrNotFound) {
				owner, err = swiftGroupRetainer(ctx, tx, i, group, sources, id, "proxy")
				if errors.Is(err, ErrNotFound) {
					continue
				}
			}
			if err != nil {
				return err
			}
			var declared bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 `+swiftCurrent+`
 AND starts_with(a.path,$4) AND jsonb_typeof(a.metadata->'metadata'->'repositoryURLs')='array' AND a.metadata->'metadata'->'repositoryURLs' ? $5)`,
				owner, SwiftMedia, group.RequireReview || sources[owner].RequireReview, swiftpkg.ArchiveDirectory+SwiftGroupKey(id), sourceURL).Scan(&declared); err != nil {
				return err
			}
			if !declared {
				continue
			}
			if len(identifiers) == limit {
				return ErrMetadataLimit
			}
			identifiers = append(identifiers, candidate)
		}
		return nil
	})
	return identifiers, err
}
