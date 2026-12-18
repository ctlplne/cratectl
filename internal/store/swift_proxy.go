// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"github.com/jackc/pgx/v5"
)

const (
	// SwiftProxyCatalogMedia is a remote package's release list as the proxy
	// admitted it.
	SwiftProxyCatalogMedia = "application/vnd.cratectl.swift-catalog+json"
	swiftProxyCatalogLimit = 4 << 20
)

// SwiftProxyCatalog lists the remote's available releases of one package:
// unique strict SemVer versions, at most the native version limit.
type SwiftProxyCatalog struct {
	Versions []string `json:"versions"`
}

// SwiftProxyCatalogPath is where a proxy keeps one package's release list.
func SwiftProxyCatalogPath(id swiftpkg.Identity) string { return SwiftFormat + "-catalog/" + id.Key() }

// ParseSwiftProxyCatalogPath recovers the canonical identity of a catalog.
func ParseSwiftProxyCatalogPath(p string) (swiftpkg.Identity, bool) {
	rest, ok := strings.CutPrefix(p, SwiftFormat+"-catalog/")
	scope, name, split := strings.Cut(rest, "/")
	if !ok || !split || rest != strings.ToLower(rest) {
		return swiftpkg.Identity{}, false
	}
	return swiftpkg.ParseIdentity(scope, name)
}

// DecodeSwiftProxyCatalog checks a stored catalog against its path.
func DecodeSwiftProxyCatalog(a Artifact, limit int) (SwiftProxyCatalog, error) {
	var c SwiftProxyCatalog
	if _, ok := ParseSwiftProxyCatalogPath(a.Path); !ok || a.MediaType != SwiftProxyCatalogMedia || len(a.Metadata) > swiftProxyCatalogLimit ||
		json.Unmarshal(a.Metadata, &c) != nil || len(c.Versions) > limit {
		return c, ErrConflict
	}
	seen := make(map[string]bool, len(c.Versions))
	for _, v := range c.Versions {
		if !swiftpkg.ValidVersion(v) || seen[v] {
			return c, ErrConflict
		}
		seen[v] = true
	}
	return c, nil
}

// swiftProxyUnverified are the fill failures that mean the remote's release
// did not verify, as opposed to a transient outage. A signed release fails
// as untrusted on a proxy without signing roots and as invalid when its
// signatures do not verify; unsupported is the name earlier versions gave
// any signed release.
var swiftProxyUnverified = []string{"upstream_integrity_failure", "upstream_archive_invalid", "upstream_metadata_invalid",
	"upstream_swift_signature_untrusted", "upstream_swift_signature_invalid", "upstream_swift_signature_unsupported"}

// SwiftProxyWithdrawn reads which releases of one package policy or the
// remote withdraws (ADR 0104).
func (s *Store) SwiftProxyWithdrawn(ctx context.Context, i Identity, repo string, id swiftpkg.Identity, limit int) (ProxyWithdrawal, error) {
	return s.proxyWithdrawn(ctx, i, repo, SwiftFormat, swiftpkg.ArchiveDirectory+id.Key()+"/", swiftProxyUnverified, limit)
}

// SwiftProxyCached reads a cached release archive of a proxy whatever its
// decision, review or lifecycle state. A fill uses it so a cached release is
// never fetched again; it is never served.
func (s *Store) SwiftProxyCached(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != SwiftFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		a, err = swiftProxyCachedInTx(ctx, tx, repo, path)
		return err
	})
	return a, err
}

func swiftProxyCachedInTx(ctx context.Context, tx pgx.Tx, repo, path string) (Artifact, error) {
	a := Artifact{Repository: repo, Path: path}
	err := tx.QueryRow(ctx, `SELECT left(digest,65),size,left(media_type,100),CASE WHEN octet_length(metadata::text)<=$3 THEN metadata ELSE NULL END
FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path, swiftMetadataLimit).Scan(&a.Digest, &a.Size, &a.MediaType, &a.Metadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	_, err = ValidateSwiftArtifact(a)
	return a, err
}

// validateSwiftRetrieval checks a filled catalog or release archive in the
// completing transaction. A cached archive never changes.
func validateSwiftRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 {
		return nil
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	if _, ok := ParseSwiftProxyCatalogPath(lease.Path); ok {
		if result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := DecodeSwiftProxyCatalog(a, 50000)
		return err
	}
	cached, err := swiftProxyCachedInTx(ctx, tx, repo.Name, lease.Path)
	switch {
	case err == nil && cached.Digest != a.Digest:
		return ErrConflict
	case err != nil && !errors.Is(err, ErrNotFound):
		return err
	}
	_, err = ValidateSwiftArtifact(a)
	return err
}
