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

// luaRocksGroupOwner returns the member that owns a rock name in a LuaRocks
// group: its explicit namespace owner, or else the first member retaining any
// rockspec or source rock of it. A denied, unreviewed or deleted file still
// retains the name, so a lower member never substitutes other bytes (ADR 0105).
func luaRocksGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, name string) (string, error) {
	var owner string
	err := tx.QueryRow(ctx, `SELECT m.name FROM unnest($2::text[]) WITH ORDINALITY m(name,ord)
WHERE EXISTS(SELECT 1 FROM cratectl.artifacts a WHERE a.tenant=$1 AND a.repository=m.name AND starts_with(a.path,$3)
 AND a.media_type=ANY($4) AND a.metadata->>'package'=$5)
ORDER BY m.ord LIMIT 1`, i.Tenant, MembersForPath(group, name+"/"), name+"-", []string{LuaRockspecMedia, LuaSourceRockMedia}, name).Scan(&owner)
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
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, LuaRocksFormat, revision)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.repository,left(a.path,400),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END,COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON a.tenant=$2 AND a.repository=m.name `+decisionJoin+nativeLifecycleJoin+`
WHERE a.media_type=ANY($3)
ORDER BY m.position,a.path COLLATE "C" LIMIT $4`, group.Settings.Members, i.Tenant, []string{LuaRockspecMedia, LuaSourceRockMedia}, limit+1, luaRocksMetadataLimit)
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

// LuaRocksGroupArtifact reads one rockspec or source rock of a LuaRocks group
// from the member that owns its rock name, under current group and member
// policy.
func (s *Store) LuaRocksGroupArtifact(ctx context.Context, i Identity, repo, path string, revision int64) (Artifact, Repository, error) {
	name, _, _, ok := luarock.ParseFileName(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, LuaRocksFormat, revision)
		if err != nil {
			return err
		}
		owner, err := luaRocksGroupOwner(ctx, tx, i, group, name)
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
		_, err = ValidateLuaRockArtifact(a)
		return err
	})
	return a, selected, err
}
