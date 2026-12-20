// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/luarock"
	"github.com/jackc/pgx/v5"
)

// ValidLuaRocksOwnerPrefix reports whether prefix is a LuaRocks group
// namespace-owner prefix: an exact lowercase rock name followed by a slash.
func ValidLuaRocksOwnerPrefix(prefix string) bool {
	name, ok := strings.CutSuffix(prefix, "/")
	return ok && luarock.ValidName(name)
}

// luaRocksGroupOwner returns the hosted member that owns a rock name in a
// LuaRocks group: its explicit namespace owner, or else the first hosted
// member retaining any rockspec or source rock of it. A denied, unreviewed or
// deleted file still retains the name, so a lower member never substitutes
// other bytes (ADR 0105). Proxy members are consulted by the server only for
// names no hosted member owns, so a remote never shadows a private rock.
func luaRocksGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, name string) (string, error) {
	var owner string
	err := tx.QueryRow(ctx, `SELECT m.name FROM unnest($2::text[]) WITH ORDINALITY m(name,ord)
WHERE EXISTS(SELECT 1 FROM cratectl.artifacts a WHERE a.tenant=$1 AND a.repository=m.name AND starts_with(a.path,$3)
 AND a.media_type=ANY($4) AND a.metadata->>'package'=$5)
ORDER BY m.ord LIMIT 1`, i.Tenant, hostedMembers(MembersForPath(group, name+"/"), sources), name+"-", []string{LuaRockspecMedia, LuaSourceRockMedia}, name).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return owner, err
}

// LuaRocksGroup lists, in one snapshot, the current files a LuaRocks group
// serves: each rock name's files come only from the member that owns it,
// under the group's and that member's review policy. Every member file counts
// toward limit, whatever its state, because each one can decide ownership.
func (s *Store) LuaRocksGroup(ctx context.Context, i Identity, repo string, revision int64, limit int) ([]LuaRockEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []LuaRockEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = entries[:0]
		group, sources, err := groupInTx(ctx, tx, i, repo, LuaRocksFormat, revision, true)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.repository,left(a.path,400),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END,COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON a.tenant=$2 AND a.repository=m.name `+decisionJoin+nativeLifecycleJoin+`
WHERE a.media_type=ANY($3)
ORDER BY m.position,a.path COLLATE "C" LIMIT $4`, hostedMembers(group.Settings.Members, sources), i.Tenant, []string{LuaRockspecMedia, LuaSourceRockMedia}, limit+1, luaRocksMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		owners := make(map[string]string)
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			var a Artifact
			var decision string
			var deleted bool
			if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Created, &a.Metadata, &decision, &deleted); err != nil {
				return err
			}
			rock, err := ValidateLuaRockArtifact(a)
			if err != nil {
				return err
			}
			owner := group.Settings.NamespaceOwners[rock.Package+"/"]
			if owner == "" {
				if owner = owners[rock.Package]; owner == "" {
					owner = a.Repository
					owners[rock.Package] = owner
				}
			}
			if owner != a.Repository || deleted || decision == "denied" ||
				((group.RequireReview || sources[a.Repository].RequireReview) && decision != "allowed") {
				continue
			}
			entries = append(entries, LuaRockEntry{Rock: rock, Digest: a.Digest, Created: a.Created})
		}
		return rows.Err()
	})
	return entries, err
}

// LuaRocksGroupArtifact reads one rockspec or rock of a LuaRocks group, or a
// file's signature, from the member that owns its rock name, under current
// group and member policy.
func (s *Store) LuaRocksGroupArtifact(ctx context.Context, i Identity, repo, path string, revision int64) (Artifact, Repository, error) {
	name, _, _, ok := luarock.ParseFileName(strings.TrimSuffix(path, LuaRockSignatureSuffix))
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, LuaRocksFormat, revision, true)
		if err != nil {
			return err
		}
		owner, err := luaRocksGroupOwner(ctx, tx, i, group, sources, name)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = luaRocksMetadataLimit
		a, err = readArtifact(ctx, tx, owner, path, group.RequireReview || selected.RequireReview, budget)
		if err != nil {
			return err
		}
		if !ValidLuaRocksFile(a) {
			return ErrConflict
		}
		return nil
	})
	return a, selected, err
}

// hostedMembers keeps the hosted members of members, in order.
func hostedMembers(members []string, sources map[string]Repository) []string {
	out := make([]string, 0, len(members))
	for _, member := range members {
		if sources[member].Mode == "hosted" {
			out = append(out, member)
		}
	}
	return out
}

// LuaRocksGroupRoute reports whether a hosted member of a LuaRocks group owns
// a rock name, and lists the proxy members its namespace owner allows, in
// member order, each read under the requester's own grant.
func (s *Store) LuaRocksGroupRoute(ctx context.Context, i Identity, repo, name string, revision int64) (bool, []Repository, error) {
	if !luarock.ValidName(name) {
		return false, nil, ErrNotFound
	}
	owned := false
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		owned, proxies = false, nil
		group, sources, err := groupInTx(ctx, tx, i, repo, LuaRocksFormat, revision, true)
		if err != nil {
			return err
		}
		if _, err := luaRocksGroupOwner(ctx, tx, i, group, sources, name); err == nil {
			owned = true
			return nil
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		for _, member := range MembersForPath(group, name+"/") {
			if sources[member].Mode == "proxy" {
				proxies = append(proxies, sources[member])
			}
		}
		return nil
	})
	return owned, proxies, err
}

// LuaRocksGroupIndex reads a LuaRocks group's members for its merged
// manifest: its proxy members and the rock names each hosted member retains,
// whatever their state, bounded by limit names per member.
func (s *Store) LuaRocksGroupIndex(ctx context.Context, i Identity, repo string, revision int64, limit int) (GroupNames, error) {
	var out GroupNames
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, LuaRocksFormat, revision, true)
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
				names, err := luaRocksRetainedNames(ctx, tx, i, member, limit)
				if err != nil {
					return err
				}
				out.Retained[member] = names
			}
		}
		return nil
	})
	return out, err
}

// luaRocksRetainedNames returns the rock names a hosted member holds any
// rockspec or source rock of, whatever its state, bounded by limit.
func luaRocksRetainedNames(ctx context.Context, tx pgx.Tx, i Identity, member string, limit int) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT left(a.metadata->>'package',200) FROM cratectl.artifacts a
WHERE a.tenant=$1 AND a.repository=$2 AND a.media_type=ANY($3) LIMIT $4`, i.Tenant, member, []string{LuaRockspecMedia, LuaSourceRockMedia}, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var name *string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if name == nil {
			return nil, ErrConflict
		}
		names[*name] = true
	}
	if len(names) > limit {
		return nil, ErrMetadataLimit
	}
	return names, rows.Err()
}
