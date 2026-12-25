// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/cran"
	"github.com/jackc/pgx/v5"
)

// CRANGroupIndex assigns a package to its first retaining member before
// filtering versions. A denied or retired preferred row still claims its name.
// The stock Repository column uses the index's digest-bound Path field.
func (s *Store) CRANGroupIndex(ctx context.Context, i Identity, repo string, revision int64, channel cran.BinaryChannel, limit int, byteLimit int64) (string, error) {
	if limit < 1 || byteLimit < 1 {
		return "", ErrMetadataLimit
	}
	limit, byteLimit = min(limit, 10000), min(byteLimit, 8<<20)
	directory, media := cran.SourceDirectory, CRANMedia
	if channel.Directory() != "" {
		directory, media = channel.Directory(), channel.MediaType()
	}
	var body strings.Builder
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, "cran", revision, true)
		if err != nil {
			return err
		}
		// The first retained package claims its name across all channels.
		// Project the full description only for the requested index.
		rows, err := tx.Query(ctx, `SELECT a.repository,left(a.path,257),left(a.digest,65),a.size,
left(a.metadata->'description'->>'Package',129),
CASE WHEN starts_with(a.path,$3) AND a.media_type=$4 AND octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END,
COALESCE(d.decision,a.decision),COALESCE(nl.deleted,false)
FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
JOIN cratectl.artifacts a ON a.tenant=$2 AND a.repository=m.name `+decisionJoin+nativeLifecycleJoin+`
ORDER BY m.position,a.path COLLATE "C" LIMIT $5`, hostedMembers(group.Settings.Members, sources), i.Tenant,
			directory, media, limit+1, cranMetadataLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		owners := make(map[string]string)
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: media}
			var name string
			var deleted bool
			if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &name, &a.Metadata, &a.Decision, &deleted); err != nil {
				return err
			}
			if !cran.ValidName(name) {
				return ErrConflict
			}
			owner := group.Settings.NamespaceOwners[name+"/"]
			if owner == "" {
				owner = owners[name]
				if owner == "" {
					owner = a.Repository
					owners[name] = owner
				}
			}
			if owner != a.Repository || !strings.HasPrefix(a.Path, directory) || deleted || a.Decision == "denied" ||
				((group.RequireReview || sources[a.Repository].RequireReview) && a.Decision != "allowed") {
				continue
			}
			metadata, err := ValidateCRANArtifact(a)
			if err != nil {
				return err
			}
			entry := metadata.indexEntry(a.Digest, true)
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

// cranHostedOwner selects by package name before checking the requested
// file or its lifecycle. All channels in a group share this owner.
func cranHostedOwner(ctx context.Context, tx pgx.Tx, i Identity, members []string, sources map[string]Repository, name string) (string, error) {
	var member string
	err := tx.QueryRow(ctx, `SELECT m.name FROM unnest($1::text[]) WITH ORDINALITY AS m(name,position)
WHERE EXISTS (SELECT 1 FROM cratectl.artifacts a WHERE a.tenant=$2 AND a.repository=m.name
AND a.metadata->'description'->>'Package'=$3)
ORDER BY m.position LIMIT 1`, hostedMembers(members, sources), i.Tenant, name).Scan(&member)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return member, err
}

// CRANGroupArtifact binds a stock download locator to the current owner,
// current group and member policy, and the exact advertised SHA-256.
func (s *Store) CRANGroupArtifact(ctx context.Context, i Identity, repo, path, digest string, revision int64) (Artifact, Repository, error) {
	coordinate, valid := cran.ParsePath(path)
	if !valid {
		_, coordinate, valid = cran.ParseBinaryPath(path)
	}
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
		member, err := cranHostedOwner(ctx, tx, i, MembersForPath(group, coordinate.Name+"/"), sources, coordinate.Name)
		if err != nil {
			return err
		}
		if member == "" {
			return ErrNotFound
		}
		selected = sources[member]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = cranMetadataLimit
		file, err = readArtifact(ctx, tx, member, path, group.RequireReview || selected.RequireReview, budget)
		if err != nil {
			return err
		}
		if file.Digest != digest {
			return ErrConflict
		}
		_, err = ValidateCRANArtifact(file)
		return err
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
// source or binary archive of, whatever its state, bounded by limit.
func cranRetainedNames(ctx context.Context, tx pgx.Tx, i Identity, member string, limit int) (map[string]bool, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 10000)
	rows, err := tx.Query(ctx, `SELECT DISTINCT left(metadata->'description'->>'Package',129) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 LIMIT $3`, i.Tenant, member, limit+1)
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
		if name == nil || !cran.ValidName(*name) {
			return nil, ErrConflict
		}
		names[*name] = true
	}
	if len(names) > limit {
		return nil, ErrMetadataLimit
	}
	return names, rows.Err()
}
