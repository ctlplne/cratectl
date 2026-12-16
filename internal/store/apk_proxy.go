// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"ctlplne.dev/cratectl/internal/apk"
	"github.com/jackc/pgx/v5"
)

// Alpine proxies (ADR 0127) cache an upstream repository's signed indexes
// under the cache policy and packages whose control checksum matches the
// cached index.
const APKUpstreamIndexMedia = "application/gzip"

// APKProxyPath classifies a proxy path as "index" or "package".
func APKProxyPath(p string) (kind, arch, file string, ok bool) {
	if arch, ok := ParseAPKIndexPath(p); ok {
		return "index", arch, "", true
	}
	arch, file, ok = apk.ParsePath(p)
	return "package", arch, file, ok
}

// APKProxyIndexArches lists the architectures whose indexes a proxy has
// cached, in order.
func (s *Store) APKProxyIndexArches(ctx context.Context, i Identity, repo string) ([]string, error) {
	out := []string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != APKFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT path FROM cratectl.artifacts WHERE repository=$1 AND media_type=$2 AND path LIKE '%/APKINDEX.tar.gz' ORDER BY path LIMIT 32`, repo, APKUpstreamIndexMedia)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			if arch, ok := ParseAPKIndexPath(p); ok {
				out = append(out, arch)
			}
		}
		return rows.Err()
	})
	return out, err
}

// ValidateAPKProxyArtifact accepts a proxy's cached object.
func ValidateAPKProxyArtifact(a Artifact) error {
	kind, _, _, ok := APKProxyPath(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	switch {
	case kind == "index" && (a.MediaType != APKUpstreamIndexMedia || a.Size > apk.MaxIndexBytes),
		kind == "package" && (a.MediaType != APKMedia || a.Size > apk.MaxPackageBytes):
		return ErrConflict
	}
	return nil
}
