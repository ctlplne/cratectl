// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"strings"

	"ctlplne.dev/cratectl/internal/cran"
	"github.com/jackc/pgx/v5"
)

// CRANGroupIndex assigns a package to its first retaining member before
// filtering versions. A denied or retired preferred row still claims its name.
// The stock Repository column uses the index's digest-bound Path field.
func (s *Store) CRANGroupIndex(ctx context.Context, i Identity, repo string, revision int64, limit int, byteLimit int64) (string, error) {
	if limit < 1 || byteLimit < 1 {
		return "", ErrMetadataLimit
	}
	limit, byteLimit = min(limit, 10000), min(byteLimit, 8<<20)
	var body strings.Builder
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "cran", revision, true)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.repository,left(a.path,257),left(a.digest,65),a.size,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END,
COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON a.tenant=$2 AND a.repository=m.name `+decisionJoin+nativeLifecycleJoin+`
WHERE starts_with(a.path,$3) AND a.media_type=$4
ORDER BY m.position,a.path COLLATE "C" LIMIT $5`, hostedMembers(group.Settings.Members, sources), i.Tenant,
			cran.SourceDirectory, CRANMedia, limit+1, cranMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		owners := make(map[string]string)
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: CRANMedia}
			var deleted bool
			if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.Metadata, &a.Decision, &deleted); err != nil {
				return err
			}
			metadata, err := ValidateCRANArtifact(a)
			if err != nil {
				return err
			}
			name := metadata.Description["Package"]
			owner := group.Settings.NamespaceOwners[name+"/"]
			if owner == "" {
				owner = owners[name]
				if owner == "" {
					owner = a.Repository
					owners[name] = owner
				}
			}
			if owner != a.Repository || deleted || a.Decision == "denied" ||
				((group.RequireReview || sources[a.Repository].RequireReview) && a.Decision != "allowed") {
				continue
			}
			entry := metadata.Description.IndexEntry(metadata.MD5, a.Digest)
			if int64(body.Len()+len(entry)) > byteLimit {
				return ErrMetadataLimit
			}
			body.WriteString(entry)
		}
		return rows.Err()
	})
	if err != nil {
		return "", err
	}
	return body.String(), nil
}

// CRANGroupArtifact binds a stock download locator to the current owner,
// current group and member policy, and the exact advertised SHA-256.
func (s *Store) CRANGroupArtifact(ctx context.Context, i Identity, repo, path, digest string, revision int64) (Artifact, Repository, error) {
	coordinate, valid := cran.ParsePath(path)
	if !valid || !uploadDigest.MatchString(digest) {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "cran", revision, true)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(group, coordinate.Name+"/") {
			source := sources[member]
			if source.Mode != "hosted" {
				continue
			}
			var retains bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
				i.Tenant, member, cran.SourceDirectory+coordinate.Name+"_", CRANMedia).Scan(&retains); err != nil {
				return err
			}
			if !retains {
				continue
			}
			selected = source
			budget := repositoryReadBudget(source)
			budget.sqlMetadataBytes = cranMetadataLimit
			file, err = readArtifact(ctx, tx, member, path, group.RequireReview || source.RequireReview, budget)
			if err != nil {
				return err
			}
			if file.Digest != digest {
				return ErrConflict
			}
			_, err = ValidateCRANArtifact(file)
			return err
		}
		return ErrNotFound
	})
	return file, selected, err
}

// CRANGroupNames reads a CRAN group's members for its merged index: its proxy
// members and the package names each hosted member retains, whatever their
// state, bounded by limit names per member. Proxy members are consulted only
// for names no hosted member owns, so a remote never shadows a private
// package.
func (s *Store) CRANGroupNames(ctx context.Context, i Identity, repo string, revision int64, limit int) (GroupNames, error) {
	var out GroupNames
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "cran", revision, true)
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
				names, err := cranRetainedNames(ctx, tx, i, member, limit)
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

// cranRetainedNames returns the package names a hosted member holds any
// source archive of, whatever its state, bounded by limit.
func cranRetainedNames(ctx context.Context, tx pgx.Tx, i Identity, member string, limit int) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT left(metadata->'description'->>'Package',200) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4 LIMIT $5`, i.Tenant, member, cran.SourceDirectory, CRANMedia, limit+1)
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
