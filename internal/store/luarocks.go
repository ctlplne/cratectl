// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"time"

	"ctlplne.dev/cratectl/internal/luarock"
	"github.com/jackc/pgx/v5"
)

const LuaRocksFormat = "luarocks"
const LuaRockspecMedia = "text/x-lua; charset=utf-8"
const LuaSourceRockMedia = "application/zip"
const luaRocksMetadataLimit = 4096

// LuaRock is the registry view of one rockspec or source rock: the identity
// its file name and rockspec declare, checked without running Lua.
type LuaRock struct {
	Package   string `json:"package"`
	Version   string `json:"version"`
	Arch      string `json:"arch"`
	Validated bool   `json:"validated"`
	// Rockspec is the digest of the rockspec a proxied source or binary rock
	// carries; hosted rocks are bound at publication instead.
	Rockspec string `json:"rockspec,omitempty"`
}

// LuaRockEntry is one current, consumable repository file.
type LuaRockEntry struct {
	Rock    LuaRock
	Digest  string
	Created time.Time
}

func luaRockMedia(arch string) string {
	if arch == luarock.ArchRockspec {
		return LuaRockspecMedia
	}
	return LuaSourceRockMedia
}

func ValidateLuaRockArtifact(a Artifact) (LuaRock, error) {
	var rock LuaRock
	name, version, arch, ok := luarock.ParseFileName(a.Path)
	limit := luarock.MaxRockBytes
	if arch == luarock.ArchRockspec {
		limit = luarock.MaxRockspecBytes
	}
	if !ok || a.MediaType != luaRockMedia(arch) || a.Size < 1 || a.Size > limit || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > luaRocksMetadataLimit || json.Unmarshal(a.Metadata, &rock) != nil || !rock.Validated ||
		rock.Package != name || rock.Version != version || rock.Arch != arch ||
		rock.Rockspec != "" && (arch == luarock.ArchRockspec || !uploadDigest.MatchString(rock.Rockspec)) {
		return LuaRock{}, ErrConflict
	}
	return rock, nil
}

// PublishLuaRock commits one inspected rockspec or source rock through the
// mutation journal. A source rock needs its rockspec already published with
// the exact bytes it carries. A file never changes: identical bytes are
// accepted again and different bytes conflict.
func (s *Store) PublishLuaRock(ctx context.Context, i Identity, repo string, a Artifact, rockspecDigest string) error {
	rock, err := ValidateLuaRockArtifact(a)
	if err != nil || rock.Arch != luarock.ArchRockspec && !uploadDigest.MatchString(rockspecDigest) {
		return ErrConflict
	}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "luarocks.rock.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != LuaRocksFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if rock.Arch != luarock.ArchRockspec {
			var digest string
			err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo,
				luarock.FileName(rock.Package, rock.Version, luarock.ArchRockspec)).Scan(&digest)
			if err != nil || digest != rockspecDigest {
				return nil, 0, ErrConflict
			}
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// LuaRocks lists the current files the caller may consume, in one snapshot:
// denied, deleted and unapproved bytes are omitted. For a proxy these are
// the cached files.
func (s *Store) LuaRocks(ctx context.Context, i Identity, repo string, limit int) ([]LuaRockEntry, error) {
	return s.LuaRocksReviewed(ctx, i, repo, false, limit)
}

// LuaRocksReviewed lists files as LuaRocks does; with review set it lists
// only allowed files whatever the repository's own policy, as a reviewed
// group reading a proxy member does.
func (s *Store) LuaRocksReviewed(ctx context.Context, i Identity, repo string, review bool, limit int) ([]LuaRockEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []LuaRockEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = entries[:0]
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != LuaRocksFormat || r.Mode != "hosted" && r.Mode != "proxy" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=ANY($2) AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 ORDER BY a.path COLLATE "C" LIMIT $4`, repo, []string{LuaRockspecMedia, LuaSourceRockMedia}, r.RequireReview || review, limit+1, luaRocksMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			var a Artifact
			var created time.Time
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
				return err
			}
			rock, err := ValidateLuaRockArtifact(a)
			if err != nil {
				return err
			}
			entries = append(entries, LuaRockEntry{Rock: rock, Digest: a.Digest, Created: created})
		}
		return rows.Err()
	})
	return entries, err
}
