// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/luarock"
	"github.com/jackc/pgx/v5"
)

const (
	// LuaRocksProxyCatalogMedia is the remote manifest as the proxy admitted
	// it: the versions that offer both a rockspec and a source rock.
	LuaRocksProxyCatalogMedia = "application/vnd.cratectl.luarocks-catalog+json"
	// LuaRocksProxyCatalogPath is where a proxy keeps the remote manifest.
	LuaRocksProxyCatalogPath  = LuaRocksFormat + "-catalog/manifest"
	luaRocksProxyCatalogLimit = 16 << 20
	// LuaRocksProxyCatalogVersions bounds the versions one remote manifest
	// may offer.
	LuaRocksProxyCatalogVersions = 200000
)

// LuaRocksProxyCatalog maps each remote rock name to its offered versions
// and, for those versions, the binary rock arches the remote offers.
// Catalogs cached before binary rocks were proxied have no Binaries.
type LuaRocksProxyCatalog struct {
	Rocks    map[string][]string            `json:"rocks"`
	Binaries map[string]map[string][]string `json:"binaries,omitempty"`
}

// DecodeLuaRocksProxyCatalog checks a stored catalog: valid, unique names
// and versions, binary arches only for listed versions, at most limit
// versions and binary arches in all.
func DecodeLuaRocksProxyCatalog(a Artifact, limit int) (LuaRocksProxyCatalog, error) {
	var c LuaRocksProxyCatalog
	if a.Path != LuaRocksProxyCatalogPath || a.MediaType != LuaRocksProxyCatalogMedia || len(a.Metadata) > luaRocksProxyCatalogLimit ||
		json.Unmarshal(a.Metadata, &c) != nil {
		return c, ErrConflict
	}
	count := 0
	listed := map[[2]string]bool{}
	for name, versions := range c.Rocks {
		if !luarock.ValidName(name) {
			return c, ErrConflict
		}
		for _, v := range versions {
			key := [2]string{name, v}
			if count++; count > limit || !luarock.ValidVersion(v) || listed[key] {
				return c, ErrConflict
			}
			listed[key] = true
		}
	}
	for name, versions := range c.Binaries {
		for v, arches := range versions {
			if !listed[[2]string{name, v}] || len(arches) == 0 {
				return c, ErrConflict
			}
			seen := make(map[string]bool, len(arches))
			for _, arch := range arches {
				if count++; count > limit || !luarock.ValidBinaryArch(arch) || seen[arch] {
					return c, ErrConflict
				}
				seen[arch] = true
			}
		}
	}
	return c, nil
}

// Arches lists a cataloged version's files: its rockspec, its source rock
// and its binary rocks.
func (c LuaRocksProxyCatalog) Arches(name, version string) []string {
	return append([]string{luarock.ArchRockspec, luarock.ArchSource}, c.Binaries[name][version]...)
}

// luaRocksProxyUnverified are the fill failures that mean the remote's file
// did not verify, as opposed to a transient outage.
var luaRocksProxyUnverified = []string{"upstream_integrity_failure", "upstream_archive_invalid", "upstream_metadata_invalid"}

// LuaRocksProxyWithdrawn reads which files of a proxy policy or the remote
// withdraws (ADR 0106).
func (s *Store) LuaRocksProxyWithdrawn(ctx context.Context, i Identity, repo string, limit int) (ProxyWithdrawal, error) {
	return s.proxyWithdrawn(ctx, i, repo, LuaRocksFormat, "", luaRocksProxyUnverified, limit)
}

// LuaRocksProxyCached reads a cached rockspec, rock or signature of a proxy
// whatever its decision, review or lifecycle state. A fill uses it so a
// cached file is never fetched again, a source rock binds its rockspec and a
// signature the file it signs; it is never served.
func (s *Store) LuaRocksProxyCached(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != LuaRocksFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		a, err = luaRocksProxyCachedInTx(ctx, tx, repo, path)
		return err
	})
	return a, err
}

func luaRocksProxyCachedInTx(ctx context.Context, tx pgx.Tx, repo, path string) (Artifact, error) {
	a := Artifact{Repository: repo, Path: path}
	err := tx.QueryRow(ctx, `SELECT left(digest,65),size,left(media_type,100),CASE WHEN octet_length(metadata::text)<=$3 THEN metadata ELSE NULL END
FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path, luaRocksMetadataLimit).Scan(&a.Digest, &a.Size, &a.MediaType, &a.Metadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	if !ValidLuaRocksFile(a) {
		return a, ErrConflict
	}
	return a, nil
}

// validateLuaRocksRetrieval checks a filled catalog, rockspec, rock or
// signature in the completing transaction. A cached file never changes, a
// source rock must bind the rockspec of its version that the proxy holds,
// and a signature the cached bytes of the file it signs.
func validateLuaRocksRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 {
		return nil
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	if lease.Path == LuaRocksProxyCatalogPath {
		if result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := DecodeLuaRocksProxyCatalog(a, LuaRocksProxyCatalogVersions)
		return err
	}
	cached, err := luaRocksProxyCachedInTx(ctx, tx, repo.Name, lease.Path)
	switch {
	case err == nil && cached.Digest != a.Digest:
		return ErrConflict
	case err != nil && !errors.Is(err, ErrNotFound):
		return err
	}
	if file, ok := strings.CutSuffix(lease.Path, LuaRockSignatureSuffix); ok {
		sig, err := ValidateLuaRockSignatureArtifact(a)
		if err != nil {
			return err
		}
		signed, err := luaRocksProxyCachedInTx(ctx, tx, repo.Name, file)
		if err != nil || signed.Digest != sig.Signs {
			return ErrConflict
		}
		return nil
	}
	rock, err := ValidateLuaRockArtifact(a)
	if err != nil {
		return err
	}
	if rock.Arch == luarock.ArchRockspec {
		return nil
	}
	rockspec, err := luaRocksProxyCachedInTx(ctx, tx, repo.Name, luarock.FileName(rock.Package, rock.Version, luarock.ArchRockspec))
	if err != nil || rockspec.Digest != rock.Rockspec {
		return ErrConflict
	}
	return nil
}
