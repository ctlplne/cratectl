// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"

	"ctlplne.dev/cratectl/internal/cargo"
	"github.com/jackc/pgx/v5"
)

// CargoSearchName is one crate that a search named. Proxy is the member whose
// upstream named it, and empty if cratectl's own state did.
type CargoSearchName struct {
	CargoSearchHit
	Proxy string
}

// CargoSearchVisible judges the crates that searches named by the endpoint's
// own state, without asking an upstream (ADR 0248). The member that a download
// would use describes its crate. The upstream's description stands only while
// the proxy that found the crate has no current index of it, requires no
// review and has not denied or retired that version. versions and bytes bound
// what is read of one crate, as for its index; ten times as much is read for
// one search.
func (s *Store) CargoSearchVisible(ctx context.Context, i Identity, repo string, names []CargoSearchName, versions int, bytes int64) ([]CargoSearchHit, error) {
	if len(names) > 3300 || versions < 1 || bytes < 1 {
		return nil, ErrMetadataLimit
	}
	out, versionsLeft, bytesLeft := make([]CargoSearchHit, 0, len(names)), 10*versions, 10*bytes
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		for _, named := range names {
			key, err := cargo.NameKey(named.Name)
			if err != nil {
				return ErrCargoUnvalidated
			}
			owner, current, err := cargoSearchOwner(ctx, tx, i, repo, key, named.Proxy)
			if searchCargoUnavailable(err) {
				continue
			}
			if err != nil {
				return err
			}
			if !current {
				open, err := cargoSearchOpen(ctx, tx, owner, named.CargoSearchHit)
				if err != nil {
					return err
				}
				if open {
					out = append(out, named.CargoSearchHit)
				}
				continue
			}
			latest, seen, read := map[string]CargoSearchHit{}, 0, int64(0)
			if owner.Mode == "hosted" {
				seen, err = cargoHostedSearch(ctx, tx, i, owner, key, true, min(versions, versionsLeft), latest)
			} else {
				seen, read, err = cargoIndexedSearch(ctx, tx, owner, key, min(versions, versionsLeft), min(bytes, bytesLeft), latest)
			}
			if err != nil {
				return err
			}
			versionsLeft, bytesLeft = versionsLeft-seen, bytesLeft-read
			for _, hit := range latest {
				if hit.Description == "" && hit.Version == named.Version {
					hit.Description = named.Description
				}
				out = append(out, hit)
			}
		}
		return nil
	})
	return out, err
}

// cargoSearchOwner finds the member whose crate a download of the name would
// use, in the group's order. A proxy without a current index of the name owns
// it if its own upstream named it, and is passed over if its upstream was
// searched and did not. Nothing is known behind any other such proxy.
func cargoSearchOwner(ctx context.Context, tx pgx.Tx, i Identity, repo, key, proxy string) (Repository, bool, error) {
	root, members, err := nativeRepositories(ctx, tx, i, repo, key, "cargo")
	if err != nil {
		return Repository{}, false, err
	}
	prefix, err := cargo.ArtifactPrefix(key)
	if err != nil {
		return Repository{}, false, ErrNotFound
	}
	for _, member := range members {
		member.RequireReview = member.RequireReview || root.RequireReview
		if member.Mode == "hosted" {
			var held bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3))`,
				i.Tenant, member.Name, prefix).Scan(&held); err != nil {
				return Repository{}, false, err
			}
			if held {
				return member, true, nil
			}
			continue
		}
		present, err := cargoProxyPresenceInTx(ctx, tx, member, key, nil)
		var unknown *CargoGroupRefresh
		if errors.As(err, &unknown) {
			if member.Settings.CargoSearch == nil {
				return Repository{}, false, ErrNotFound
			}
			if member.Name == proxy {
				return member, false, nil
			}
			continue
		}
		if err != nil {
			return Repository{}, false, err
		}
		if present {
			return member, true, nil
		}
	}
	return Repository{}, false, ErrNotFound
}

func cargoSearchOpen(ctx context.Context, tx pgx.Tx, proxy Repository, hit CargoSearchHit) (bool, error) {
	if proxy.RequireReview {
		return false, nil
	}
	path, err := CargoProxyPath(hit.Name, hit.Version)
	if err != nil {
		return false, ErrCargoUnvalidated
	}
	var kept bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.path=$2 AND (COALESCE(nl.deleted,false) OR COALESCE(d.decision,a.decision)='denied'))`, proxy.Name, path).Scan(&kept)
	return !kept, err
}

// cargoIndexedSearch offers the versions that the proxy's index would list
// without a yank, whether their archives are here or not. Under review only
// allowed archives count.
func cargoIndexedSearch(ctx context.Context, tx pgx.Tx, r Repository, name string, limit int, budget int64, latest map[string]CargoSearchHit) (int, int64, error) {
	a, catalog, err := cargoCatalogInTx(ctx, tx, r, name, budget)
	if err != nil {
		return 0, 0, err
	}
	if len(catalog.Entries) > limit {
		return 0, 0, ErrMetadataLimit
	}
	paths, digests, err := cargoCatalogPaths(catalog, name)
	if err != nil {
		return 0, 0, err
	}
	rows, err := tx.Query(ctx, `SELECT p.position,left(COALESCE(a.metadata->>'description',''),513)
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS p(path,digest,position)
LEFT JOIN cratectl.artifacts a ON (a.repository,a.path,a.source_revision,a.digest)=($3,p.path,$4,p.digest)
LEFT JOIN cratectl.content_decisions d ON (d.repository,d.digest)=($3,p.digest)
LEFT JOIN cratectl.artifact_lifecycle nl ON (nl.repository,nl.path)=($3,p.path)
WHERE NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
AND (NOT $5::boolean OR (a.media_type=$6 AND COALESCE(d.decision,a.decision)='allowed'))
ORDER BY p.position`, paths, digests, r.Name, r.SourceRevision, r.RequireReview, cargo.MediaType)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var position int
		var description string
		if err := rows.Scan(&position, &description); err != nil {
			return 0, 0, err
		}
		if position < 1 || position > len(catalog.Entries) || len(description) > 512 {
			return 0, 0, ErrCargoUnvalidated
		}
		if row := catalog.Entries[position-1]; !row.Yanked {
			selectCargoSearchHit(latest, CargoSearchHit{Name: row.Name, Version: row.Version, Description: description})
		}
	}
	return len(catalog.Entries), int64(len(a.Metadata)), rows.Err()
}
