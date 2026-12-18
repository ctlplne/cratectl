// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"ctlplne.dev/cratectl/internal/chefcb"
	"github.com/jackc/pgx/v5"
)

// Hosted Chef cookbook repositories (ADR 0118) store one archive per cookbook
// version with its metadata.json document.
const (
	ChefFormat       = "chef"
	ChefArchiveMedia = "application/gzip"
)

// ChefCookbook is a stored archive's metadata.
type ChefCookbook struct {
	Metadata  json.RawMessage `json:"metadata"`
	Validated bool            `json:"archive_validated"`
}

// ValidateChefArtifact checks a stored cookbook reference.
func ValidateChefArtifact(a Artifact) (ChefCookbook, chefcb.Metadata, error) {
	var cb ChefCookbook
	c, ok := chefcb.ParseArchivePath(a.Path)
	if !ok || a.MediaType != ChefArchiveMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > chefcb.MaxArchiveBytes ||
		len(a.Metadata) > 2*chefcb.MaxMetadataBytes || json.Unmarshal(a.Metadata, &cb) != nil || !cb.Validated {
		return ChefCookbook{}, chefcb.Metadata{}, ErrConflict
	}
	m, err := chefcb.Check(cb.Metadata, c)
	if err != nil {
		return ChefCookbook{}, chefcb.Metadata{}, ErrConflict
	}
	return cb, m, nil
}

// PublishChefCookbook commits one immutable cookbook version.
func (s *Store) PublishChefCookbook(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, _, err := ValidateChefArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "chef.cookbook.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != ChefFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := notDeletedInTx(ctx, tx, repo, a.Path); err != nil {
			return nil, 0, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, a.Path).Scan(&exists); err != nil {
			return nil, 0, err
		}
		if exists {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// ChefUniverse lists every consumable cookbook version under current
// decisions, review and lifecycle.
func (s *Store) ChefUniverse(ctx context.Context, i Identity, repo string, limit int) ([]Artifact, error) {
	var out []Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ChefFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND starts_with(a.path,'cookbooks/') AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $4`, repo, ChefArchiveMedia, r.RequireReview, limit+1, 2*chefcb.MaxMetadataBytes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
				return err
			}
			if len(out) >= limit {
				return ErrMetadataLimit
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ChefCookbookVersion reads one consumable cookbook version.
func (s *Store) ChefCookbookVersion(ctx context.Context, i Identity, repo string, c chefcb.Coordinate) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != ChefFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = 2 * chefcb.MaxMetadataBytes
		if a, err = readArtifact(ctx, tx, repo, c.ArchivePath(), r.RequireReview, budget); err != nil {
			return err
		}
		_, _, err = ValidateChefArtifact(a)
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return a, err
}

// chefGroupOwner returns the hosted member that owns a cookbook in a group:
// its explicit namespace owner, or else the first hosted member holding any
// version of it, whatever that version's state (ADR 0119). Proxy members
// answer only for cookbooks no hosted member owns.
func chefGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, name string) (string, error) {
	prefix := "cookbooks/" + name + "/"
	for _, member := range MembersForPath(group, prefix) {
		if sources[member].Mode != "hosted" {
			continue
		}
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, prefix, ChefArchiveMedia).Scan(&holds); err != nil {
			return "", err
		}
		if holds {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// ChefGroupUniverse lists, for every cookbook a hosted member holds, its
// owner's consumable versions under the group's and the owner's review.
func (s *Store) ChefGroupUniverse(ctx context.Context, i Identity, group string, groupRevision int64, limit int) ([]Artifact, error) {
	var out []Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, ChefFormat, groupRevision, true)
		if err != nil {
			return err
		}
		owners := map[string]string{}
		for _, member := range g.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			rows, err := tx.Query(ctx, `SELECT DISTINCT split_part(a.path,'/',2) FROM cratectl.artifacts a WHERE a.repository=$1 AND starts_with(a.path,'cookbooks/') AND a.media_type=$2 LIMIT $3`,
				member, ChefArchiveMedia, limit+1)
			if err != nil {
				return err
			}
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					rows.Close()
					return err
				}
				if _, seen := owners[name]; !seen {
					owners[name] = ""
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		for name := range owners {
			owner, err := chefGroupOwner(ctx, tx, i, g, sources, name)
			if errors.Is(err, ErrNotFound) {
				// The cookbook's namespace owner is a member that does not
				// hold it.
				continue
			}
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $6`, owner, "cookbooks/"+name+"/", ChefArchiveMedia,
				g.RequireReview || sources[owner].RequireReview, 2*chefcb.MaxMetadataBytes, limit+1)
			if err != nil {
				return err
			}
			for rows.Next() {
				var a Artifact
				if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
					rows.Close()
					return err
				}
				if len(out) >= limit {
					rows.Close()
					return ErrMetadataLimit
				}
				out = append(out, a)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// ChefGroupCookbookVersion reads one version from the cookbook's owner.
func (s *Store) ChefGroupCookbookVersion(ctx context.Context, i Identity, group string, c chefcb.Coordinate, groupRevision int64) (Artifact, Repository, error) {
	var a Artifact
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, ChefFormat, groupRevision, true)
		if err != nil {
			return err
		}
		name, err := chefGroupOwner(ctx, tx, i, g, sources, c.Name)
		if err != nil {
			return err
		}
		owner = sources[name]
		budget := repositoryReadBudget(owner)
		budget.sqlMetadataBytes = 2 * chefcb.MaxMetadataBytes
		if a, err = readArtifact(ctx, tx, name, c.ArchivePath(), g.RequireReview || owner.RequireReview, budget); err != nil {
			return err
		}
		_, _, err = ValidateChefArtifact(a)
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return a, owner, err
}

// maxChefGroupOwnershipNames bounds one ownership check of universe
// candidates; the public Supermarket lists a few thousand cookbooks.
const maxChefGroupOwnershipNames = 1 << 16

// ChefGroupProxies returns the proxy members that may answer for a cookbook
// no hosted member owns, in member order and as its namespace owner allows,
// each carrying the group's review as well as its own. None is returned
// while a hosted member owns it. Without a name it returns every proxy
// member, for merging universes.
func (s *Store) ChefGroupProxies(ctx context.Context, i Identity, group, name string, groupRevision int64) ([]Repository, error) {
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, ChefFormat, groupRevision, true)
		if err != nil {
			return err
		}
		members := g.Settings.Members
		if name != "" {
			if _, err := chefGroupOwner(ctx, tx, i, g, sources, name); !errors.Is(err, ErrNotFound) {
				return err
			}
			members = MembersForPath(g, "cookbooks/"+name+"/")
		}
		for _, member := range members {
			if source := sources[member]; source.Mode == "proxy" {
				source.RequireReview = source.RequireReview || g.RequireReview
				proxies = append(proxies, source)
			}
		}
		return nil
	})
	return proxies, err
}

// ChefGroupOwnedCookbooks reports which of the named cookbooks a hosted
// member of the group owns, so a proxy member's universe entries for them
// are left out.
func (s *Store) ChefGroupOwnedCookbooks(ctx context.Context, i Identity, group string, groupRevision int64, names []string) (map[string]bool, error) {
	if len(names) > maxChefGroupOwnershipNames {
		return nil, ErrMetadataLimit
	}
	owned := map[string]bool{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, ChefFormat, groupRevision, true)
		if err != nil {
			return err
		}
		var hosted []string
		for _, member := range g.Settings.Members {
			if sources[member].Mode == "hosted" {
				hosted = append(hosted, member)
			}
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT a.repository,split_part(a.path,'/',2) FROM cratectl.artifacts a
WHERE a.repository=ANY($1) AND a.media_type=$2 AND starts_with(a.path,'cookbooks/') AND split_part(a.path,'/',2)=ANY($3)`, hosted, ChefArchiveMedia, names)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var member, name string
			if err := rows.Scan(&member, &name); err != nil {
				return err
			}
			if slices.Contains(MembersForPath(g, "cookbooks/"+name+"/"), member) {
				owned[name] = true
			}
		}
		return rows.Err()
	})
	return owned, err
}
