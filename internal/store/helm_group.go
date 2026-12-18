// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"strings"

	"ctlplne.dev/cratectl/internal/helmchart"
	"github.com/jackc/pgx/v5"
)

// HelmGroupIndex assigns each chart name to its first retaining hosted member
// (or its explicit namespace owner) before filtering versions. Proxy members
// are consulted by the server only for names no hosted member owns, so a
// remote never shadows a private chart. A denied or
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
		group, sources, err := groupInTx(ctx, tx, i, repo, HelmFormat, revision, true)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.repository,left(a.path,257),left(a.digest,65),a.size,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END,a.created_at,
COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON a.tenant=$2 AND a.repository=m.name `+decisionJoin+nativeLifecycleJoin+`
WHERE starts_with(a.path,$3) AND a.media_type=$4
ORDER BY m.position,a.path COLLATE "C" LIMIT $5`, hostedMembers(group.Settings.Members, sources), i.Tenant,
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
// The locator with .prov appended reads the owner's provenance file for that
// archive, served only while the archive itself is.
func (s *Store) HelmGroupArtifact(ctx context.Context, i Identity, repo, request string, revision int64) (Artifact, Repository, error) {
	archive, provenance := strings.CutSuffix(request, helmchart.ProvenanceSuffix)
	coordinate, digest, valid := helmchart.ParsePinnedPath(archive)
	if !valid {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, HelmFormat, revision, true)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(group, coordinate.Name+"/") {
			if sources[member].Mode != "hosted" {
				continue
			}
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
			review := group.RequireReview || selected.RequireReview
			file, err = readArtifact(ctx, tx, member, coordinate.Path(), review, budget)
			if err != nil {
				return err
			}
			if file.Digest != digest {
				return ErrConflict
			}
			if _, err = ValidateHelmArtifact(file); err != nil || !provenance {
				return err
			}
			if file, err = readArtifact(ctx, tx, member, coordinate.Path()+helmchart.ProvenanceSuffix, review, budget); err != nil {
				return err
			}
			signed, err := ValidateHelmProvenanceArtifact(file)
			if err == nil && signed.ChartDigest != digest {
				err = ErrConflict
			}
			return err
		}
		return ErrNotFound
	})
	return file, selected, err
}

// helmRetainedNames returns the chart names a hosted member holds any archive
// of, whatever its state, bounded by limit. name restricts the scan to one
// chart.
func helmRetainedNames(ctx context.Context, tx pgx.Tx, i Identity, member, name string, limit int) (map[string]bool, error) {
	prefix := helmchart.ChartDirectory
	if name != "" {
		prefix += name + "-"
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT left(metadata->'chart'->>'name',200) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4 AND ($5='' OR metadata->'chart'->>'name'=$5) LIMIT $6`,
		i.Tenant, member, prefix, HelmMedia, name, limit+1)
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

// HelmGroupNames reads a Helm group's members for its merged index: its proxy
// members and the chart names each hosted member retains, bounded by limit
// names per member.
func (s *Store) HelmGroupNames(ctx context.Context, i Identity, repo string, revision int64, limit int) (GroupNames, error) {
	var out GroupNames
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, HelmFormat, revision, true)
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
				if out.Retained[member], err = helmRetainedNames(ctx, tx, i, member, "", limit); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return out, err
}
