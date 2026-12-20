// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/rubygem"
	"github.com/jackc/pgx/v5"
)

// rubyGemsRetainedNames returns the gem names a hosted member holds any
// archive of, whatever its decision, review or lifecycle state, bounded by
// limit. name restricts the scan to one gem.
func rubyGemsRetainedNames(ctx context.Context, tx pgx.Tx, i Identity, member, name string, limit int) (map[string]bool, error) {
	prefix := rubygem.GemDirectory
	if name != "" {
		prefix += name + "-"
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT left(a.metadata->'spec'->>'name',200) FROM cratectl.artifacts a
WHERE a.tenant=$1 AND a.repository=$2 AND a.media_type=$3 AND starts_with(a.path,$4)
 AND ($5='' OR a.metadata->'spec'->>'name'=$5) LIMIT $6`, i.Tenant, member, RubyGemsMedia, prefix, name, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var retained *string
		if err := rows.Scan(&retained); err != nil {
			return nil, err
		}
		if retained == nil {
			return nil, ErrConflict
		}
		names[*retained] = true
	}
	if len(names) > limit {
		return nil, ErrMetadataLimit
	}
	return names, rows.Err()
}

// rubyGemsGroupOwner returns the hosted member that owns a gem name in a
// RubyGems group: its explicit namespace owner, or else the first hosted
// member retaining any archive of it. A denied, unreviewed or deleted release
// still retains the name, so a lower member never substitutes different
// bytes (ADR 0098). Proxy members are consulted by the server only for names
// no hosted member owns, so a remote never shadows a private gem.
func rubyGemsGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, name string) (string, error) {
	for _, member := range MembersForPath(group, name+"/") {
		if sources[member].Mode != "hosted" {
			continue
		}
		names, err := rubyGemsRetainedNames(ctx, tx, i, member, name, 1)
		if err != nil {
			return "", err
		}
		if names[name] {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// rubyGemsArchiveOwner returns the hosted member of a RubyGems group that
// owns an archive path: the owner of the gem name the archive's own spec
// declares, among the names its file name can spell. An archive the owner
// does not hold, though a lower member does, has no owner, as its download
// through the group answers 404.
func rubyGemsArchiveOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, path string) (string, error) {
	file, ok := strings.CutPrefix(path, rubygem.GemDirectory)
	if !ok {
		return "", ErrNotFound
	}
	for _, candidate := range rubygem.ArchiveCandidates(file) {
		owner, err := rubyGemsGroupOwner(ctx, tx, i, group, sources, candidate.Name)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return "", err
		}
		var name string
		err = tx.QueryRow(ctx, `SELECT COALESCE(metadata->'spec'->>'name','') FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND path=$3 AND media_type=$4`,
			i.Tenant, owner, path, RubyGemsMedia).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return "", err
		}
		if name == candidate.Name {
			return owner, nil
		}
	}
	return "", ErrNotFound
}

// RubyGemsGroup lists the consumable gems of a RubyGems group, or one gem's
// releases when name is set. Each name's releases come only from its owner,
// under the group's and the owner's review policy.
func (s *Store) RubyGemsGroup(ctx context.Context, i Identity, repo, name string, revision int64, limit int) ([]RubyGemEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	if name != "" && !rubygem.ValidName(name) {
		return nil, ErrNotFound
	}
	var entries []RubyGemEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = nil
		group, sources, err := groupInTx(ctx, tx, i, repo, RubyGemsFormat, revision, true)
		if err != nil {
			return err
		}
		if name != "" {
			owner, err := rubyGemsGroupOwner(ctx, tx, i, group, sources, name)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			entries, err = rubyGemsInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, sources[owner].Settings.SignaturePolicy, name, limit)
			return err
		}
		retained := make(map[string]map[string]bool, len(group.Settings.Members))
		for _, member := range group.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			if retained[member], err = rubyGemsRetainedNames(ctx, tx, i, member, "", limit); err != nil {
				return err
			}
		}
		owners := map[string]string{}
		owner := func(gem string) string {
			if current, ok := owners[gem]; ok {
				return current
			}
			for _, member := range MembersForPath(group, gem+"/") {
				if retained[member][gem] {
					owners[gem] = member
					return member
				}
			}
			owners[gem] = ""
			return ""
		}
		for _, member := range group.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			listed, err := rubyGemsInTx(ctx, tx, member, group.RequireReview || sources[member].RequireReview, sources[member].Settings.SignaturePolicy, "", limit-len(entries))
			if err != nil {
				return err
			}
			for _, entry := range listed {
				if owner(entry.Spec.Name) == member {
					entries = append(entries, entry)
				}
			}
		}
		return nil
	})
	return entries, err
}

// RubyGemsGroupArtifact reads gems/FULL_NAME.gem from the member that owns
// its gem name under current group and member policy. A file name with '-'
// in the gem name can be read several ways; the first reading whose owner
// holds an archive of exactly that name wins.
func (s *Store) RubyGemsGroupArtifact(ctx context.Context, i Identity, repo, path string, revision int64) (Artifact, Repository, RubyGem, error) {
	file, ok := strings.CutPrefix(path, rubygem.GemDirectory)
	candidates := rubygem.ArchiveCandidates(file)
	if !ok || len(candidates) == 0 {
		return Artifact{}, Repository{}, RubyGem{}, ErrNotFound
	}
	var a Artifact
	var selected Repository
	var gem RubyGem
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, RubyGemsFormat, revision, true)
		if err != nil {
			return err
		}
		for _, candidate := range candidates {
			owner, err := rubyGemsGroupOwner(ctx, tx, i, group, sources, candidate.Name)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			selected = sources[owner]
			budget := repositoryReadBudget(selected)
			budget.sqlMetadataBytes = rubyGemsMetadataLimit
			a, err = readArtifact(ctx, tx, owner, path, group.RequireReview || selected.RequireReview, budget)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if gem, err = ValidateRubyGemArtifact(a); err != nil {
				return err
			}
			if gem.Spec.Name != candidate.Name {
				continue
			}
			return nil
		}
		return ErrNotFound
	})
	return a, selected, gem, err
}

// RubyGemsGroupRoute reports whether a hosted member of a RubyGems group owns
// a gem name, and lists the proxy members its namespace owner allows, in
// member order, each read under the requester's own grant. With no name it
// lists every proxy member.
func (s *Store) RubyGemsGroupRoute(ctx context.Context, i Identity, repo, name string, revision int64) (bool, []Repository, error) {
	if name != "" && !rubygem.ValidName(name) {
		return false, nil, ErrNotFound
	}
	owned := false
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		owned, proxies = false, nil
		group, sources, err := groupInTx(ctx, tx, i, repo, RubyGemsFormat, revision, true)
		if err != nil {
			return err
		}
		members := group.Settings.Members
		if name != "" {
			if _, err := rubyGemsGroupOwner(ctx, tx, i, group, sources, name); err == nil {
				owned = true
				return nil
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
			members = MembersForPath(group, name+"/")
		}
		for _, member := range members {
			if sources[member].Mode == "proxy" {
				proxies = append(proxies, sources[member])
			}
		}
		return nil
	})
	return owned, proxies, err
}

// RubyGemsGroupIndex reads a RubyGems group's members for its merged index,
// bounded by limit names per hosted member.
func (s *Store) RubyGemsGroupIndex(ctx context.Context, i Identity, repo string, revision int64, limit int) (GroupNames, error) {
	var out GroupNames
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, RubyGemsFormat, revision, true)
		if err != nil {
			return err
		}
		out = GroupNames{Group: group, Retained: map[string]map[string]bool{}, Hosted: map[string]bool{}}
		for _, member := range group.Settings.Members {
			switch sources[member].Mode {
			case "proxy":
				out.Proxies = append(out.Proxies, sources[member])
			case "hosted":
				out.Hosted[member] = true
				if out.Retained[member], err = rubyGemsRetainedNames(ctx, tx, i, member, "", limit); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return out, err
}
