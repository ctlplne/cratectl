// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"ctlplne.dev/cratectl/internal/helmchart"
	"github.com/jackc/pgx/v5"
)

// HelmGroupIndex assigns each chart name to its first retaining hosted member
// (or its explicit namespace owner) before filtering versions. A denied or
// deleted release in the owner still claims the name, so a lower member cannot
// substitute different bytes for it. Each entry's Path is the digest-pinned
// group locator.
func (s *Store) HelmGroupIndex(ctx context.Context, i Identity, repo string, revision int64, limit int) ([]HelmIndexEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 10000)
	var entries []HelmIndexEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = entries[:0]
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, HelmFormat, revision)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.repository,left(a.path,257),left(a.digest,65),a.size,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END,a.created_at,
COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON a.tenant=$2 AND a.repository=m.name `+decisionJoin+nativeLifecycleJoin+`
WHERE starts_with(a.path,$3) AND a.media_type=$4
ORDER BY m.position,a.path COLLATE "C" LIMIT $5`, group.Settings.Members, i.Tenant,
			helmchart.ChartDirectory, HelmMedia, limit+1, helmMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		owners := make(map[string]string)
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: HelmMedia}
			var deleted bool
			if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.Metadata, &a.Created, &a.Decision, &deleted); err != nil {
				return err
			}
			metadata, err := ValidateHelmArtifact(a)
			if err != nil {
				return err
			}
			name := metadata.Chart.Name
			owner := group.Settings.NamespaceOwners[name+"/"]
			if owner == "" {
				if owner = owners[name]; owner == "" {
					owner = a.Repository
					owners[name] = owner
				}
			}
			if owner != a.Repository || deleted || a.Decision == "denied" ||
				((group.RequireReview || sources[a.Repository].RequireReview) && a.Decision != "allowed") {
				continue
			}
			coordinate := helmchart.Coordinate{Name: name, Version: metadata.Chart.Version}
			entries = append(entries, HelmIndexEntry{Chart: metadata.Chart, Path: coordinate.PinnedPath(a.Digest), Digest: a.Digest, Created: a.Created})
		}
		return rows.Err()
	})
	return entries, err
}

// HelmGroupArtifact binds a pinned group locator to the chart name's current
// owner, current group and member policy, and the exact advertised digest.
func (s *Store) HelmGroupArtifact(ctx context.Context, i Identity, repo, request string, revision int64) (Artifact, Repository, error) {
	coordinate, digest, valid := helmchart.ParsePinnedPath(request)
	if !valid {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := hostedGroupInTx(ctx, tx, i, repo, HelmFormat, revision)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(group, coordinate.Name+"/") {
			var retains bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4 AND metadata->'chart'->>'name'=$5)`,
				i.Tenant, member, helmchart.ChartDirectory+coordinate.Name+"-", HelmMedia, coordinate.Name).Scan(&retains); err != nil {
				return err
			}
			if !retains {
				continue
			}
			selected = sources[member]
			budget := repositoryReadBudget(selected)
			budget.sqlMetadataBytes = helmMetadataLimit
			file, err = readArtifact(ctx, tx, member, coordinate.Path(), group.RequireReview || selected.RequireReview, budget)
			if err != nil {
				return err
			}
			if file.Digest != digest {
				return ErrConflict
			}
			_, err = ValidateHelmArtifact(file)
			return err
		}
		return ErrNotFound
	})
	return file, selected, err
}
