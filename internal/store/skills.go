// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/skills"
	"github.com/jackc/pgx/v5"
)

// Skills repositories (ADR 0158) hold agent skills. Each version is one
// deterministic ZIP of a folder whose SKILL.md declares the skill, served
// through a ClawHub-compatible registry API. The first publisher of a slug
// owns it.
const (
	SkillsFormat        = "skills"
	SkillsPackageMedia  = "application/zip"
	skillsMetadataLimit = 64 << 10
)

// SkillsVersion is one stored version's registry metadata.
type SkillsVersion struct {
	Slug        string             `json:"slug"`
	Version     string             `json:"version"`
	DisplayName string             `json:"display_name"`
	Summary     string             `json:"summary,omitempty"`
	Changelog   string             `json:"changelog"`
	Tags        []string           `json:"tags,omitempty"`
	Owner       string             `json:"owner"`
	Fingerprint string             `json:"fingerprint"`
	Files       int                `json:"files"`
	Manifest    skills.Frontmatter `json:"manifest"`
	// Published is the publication time in Unix milliseconds; replicas keep
	// the source's, so latest does not depend on when a copy arrived.
	Published int64 `json:"published_at"`
	Validated bool  `json:"skills_validated"`
}

// SkillsEntry is one current, consumable skill version.
type SkillsEntry struct {
	Version SkillsVersion
	Digest  string
	Size    int64
	Created time.Time
}

// ValidateSkillsArtifact checks a stored skill version's reference and
// metadata.
func ValidateSkillsArtifact(a Artifact) (SkillsVersion, error) {
	var v SkillsVersion
	slug, version, ok := skills.ParsePackagePath(a.Path)
	if !ok || a.MediaType != SkillsPackageMedia || a.Size < 22 || a.Size > skills.MaxPackageBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > skillsMetadataLimit || json.Unmarshal(a.Metadata, &v) != nil || !v.Validated || v.Slug != slug || v.Version != version ||
		v.Files < 1 || v.Files > skills.MaxFiles || len(v.Fingerprint) != 64 || v.Owner == "" || v.DisplayName == "" || len(v.Tags) > 32 || v.Published < 1 {
		return SkillsVersion{}, ErrConflict
	}
	return v, nil
}

// PublishSkillsVersion commits one assembled version through the mutation
// journal. A version never changes, and only the slug's owner (its first
// publisher) or an administrator publishes further versions; an
// administrator's version keeps the existing owner.
func (s *Store) PublishSkillsVersion(ctx context.Context, i Identity, repo string, a Artifact) error {
	v, err := ValidateSkillsArtifact(a)
	if err != nil {
		return err
	}
	_, err = s.MutateRepository(ctx, i, repo, "", "", "skills.version.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != SkillsFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		owner, err := skillsOwnerInTx(ctx, tx, repo, v.Slug)
		switch {
		case errors.Is(err, ErrNotFound):
		case err != nil:
			return nil, 0, err
		case owner != i.Actor && i.Role != "admin":
			return nil, 0, ErrDenied
		case owner != v.Owner:
			v.Owner = owner
			if a.Metadata, err = json.Marshal(v); err != nil {
				return nil, 0, err
			}
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size, "owner": v.Owner}, 201, nil
	})
	return err
}

// skillsOwnerInTx reads the owner recorded with a slug's first version. A
// denied or deleted version still holds the slug.
func skillsOwnerInTx(ctx context.Context, tx pgx.Tx, repo, slug string) (string, error) {
	var owner string
	err := tx.QueryRow(ctx, `SELECT left(COALESCE(metadata->>'owner',''),129) FROM cratectl.artifacts
WHERE repository=$1 AND starts_with(path,$2) AND media_type=$3 ORDER BY created_at, path LIMIT 1`, repo, slug+"/", SkillsPackageMedia).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return owner, err
}

// SkillsVersions lists the current, consumable versions of one skill, or of
// every skill when slug is empty, in one snapshot: denied, deleted and
// unapproved versions are omitted.
func (s *Store) SkillsVersions(ctx context.Context, i Identity, repo, slug string, limit int) ([]SkillsEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	prefix := ""
	if slug != "" {
		if !skills.ValidSlug(slug) {
			return nil, ErrNotFound
		}
		prefix = slug + "/"
	}
	var entries []SkillsEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != SkillsFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		entries, err = skillsVersionsInTx(ctx, tx, repo, r.RequireReview, prefix, min(limit, 50000))
		return err
	})
	return entries, err
}

func skillsVersionsInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, prefix string, limit int) ([]SkillsEntry, error) {
	rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, SkillsPackageMedia, review, prefix, limit+1, skillsMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []SkillsEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		a := Artifact{MediaType: SkillsPackageMedia}
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &created, &a.Metadata); err != nil {
			return nil, err
		}
		v, err := ValidateSkillsArtifact(a)
		if err != nil {
			return nil, err
		}
		entries = append(entries, SkillsEntry{Version: v, Digest: a.Digest, Size: a.Size, Created: created})
	}
	return entries, rows.Err()
}

// SkillsVersionPaths lists every retained version of a hosted skill,
// deleted and denied ones included, with the skill's owner.
func (s *Store) SkillsVersionPaths(ctx context.Context, i Identity, repo, slug string) ([]string, string, error) {
	if !skills.ValidSlug(slug) {
		return nil, "", ErrNotFound
	}
	var paths []string
	var owner string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != SkillsFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		if owner, err = skillsOwnerInTx(ctx, tx, repo, slug); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT left(path,400) FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) AND media_type=$3
ORDER BY path COLLATE "C" LIMIT 10001`, repo, slug+"/", SkillsPackageMedia)
		if err != nil {
			return err
		}
		if paths, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		if len(paths) > 10000 {
			return ErrMetadataLimit
		}
		return nil
	})
	return paths, owner, err
}

// skillsGroupOwner returns the member that owns a slug in a Skills group: its
// explicit namespace owner, or else the first member retaining any version
// of it. A denied or deleted version still retains the slug, so a lower
// member never substitutes different bytes (ADR 0094).
// Only hosted members own slugs here: a proxy member is consulted, by the
// server, only for slugs no hosted member holds, so a remote registry never
// shadows a private skill.
func skillsGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, slug string) (string, error) {
	for _, member := range MembersForPath(group, slug+"/") {
		if sources[member].Mode != "hosted" {
			continue
		}
		var retains bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`, i.Tenant, member, slug+"/", SkillsPackageMedia).Scan(&retains); err != nil {
			return "", err
		}
		if retains {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// SkillsGroupVersions lists, for one slug or for every slug, the owning
// member's consumable versions under the group's and the member's review
// policy, each tagged with that member.
func (s *Store) SkillsGroupVersions(ctx context.Context, i Identity, repo, slug string, revision int64, limit int) (map[string][]SkillsEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	if slug != "" && !skills.ValidSlug(slug) {
		return nil, ErrNotFound
	}
	limit = min(limit, 50000)
	out := map[string][]SkillsEntry{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SkillsFormat, revision, true)
		if err != nil {
			return err
		}
		if slug != "" {
			owner, err := skillsGroupOwner(ctx, tx, i, group, sources, slug)
			if err != nil {
				return err
			}
			out[owner], err = skillsVersionsInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, slug+"/", limit)
			return err
		}
		// Every slug comes from the member that owns it.
		owners := map[string]string{}
		seen := 0
		for _, member := range group.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			entries, err := skillsVersionsInTx(ctx, tx, member, group.RequireReview || sources[member].RequireReview, "", limit-seen)
			if err != nil {
				return err
			}
			seen += len(entries)
			for _, e := range entries {
				name := e.Version.Slug
				if _, decided := owners[name]; !decided {
					owner, err := skillsGroupOwner(ctx, tx, i, group, sources, name)
					if err != nil {
						return err
					}
					owners[name] = owner
				}
				if owners[name] == member {
					out[member] = append(out[member], e)
				}
			}
			if seen >= limit {
				return ErrMetadataLimit
			}
		}
		return nil
	})
	return out, err
}

// SkillsGroupArtifact reads one version from the member that owns its slug,
// under the group's and the member's review policy. The owner is returned
// whenever one holds the slug, even when the version cannot be read there,
// so callers can tell an owned slug from one no hosted member holds.
func (s *Store) SkillsGroupArtifact(ctx context.Context, i Identity, repo, slug, version string, revision int64) (Artifact, Repository, error) {
	if !skills.ValidSlug(slug) || !skills.ValidVersion(version) {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SkillsFormat, revision, true)
		if err != nil {
			return err
		}
		owner, err := skillsGroupOwner(ctx, tx, i, group, sources, slug)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = skillsMetadataLimit
		file, err = readArtifact(ctx, tx, owner, skills.PackagePath(slug, version), group.RequireReview || selected.RequireReview, budget)
		if err != nil {
			return err
		}
		_, err = ValidateSkillsArtifact(file)
		return err
	})
	return file, selected, err
}

// SkillsGroupProxies lists the proxy members a Skills group may consult, in
// member order, each read under the requester's own grant: for one slug,
// only those its namespace owner allows, so a slug pinned to a hosted member
// never falls through to a proxy; for listings, every proxy member.
func (s *Store) SkillsGroupProxies(ctx context.Context, i Identity, repo, slug string, revision int64) ([]Repository, error) {
	var out []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SkillsFormat, revision, true)
		if err != nil {
			return err
		}
		members := group.Settings.Members
		if slug != "" {
			members = MembersForPath(group, slug+"/")
		}
		for _, member := range members {
			if sources[member].Mode == "proxy" {
				out = append(out, sources[member])
			}
		}
		return nil
	})
	return out, err
}

// SkillsGroupHostedSlugs reports which of slugs a hosted member of a Skills
// group owns: a member the slug's namespace owner allows that retains any
// version of it, in any decision, review or lifecycle state. A proxy member
// never answers for such a slug, even while none of the owner's versions is
// consumable (ADR 0094).
func (s *Store) SkillsGroupHostedSlugs(ctx context.Context, i Identity, repo string, revision int64, slugs []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(slugs) == 0 {
		return out, nil
	}
	if len(slugs) > 50000 {
		return nil, ErrMetadataLimit
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, SkillsFormat, revision, true)
		if err != nil {
			return err
		}
		hosted := []string{}
		for _, member := range group.Settings.Members {
			if sources[member].Mode == "hosted" {
				hosted = append(hosted, member)
			}
		}
		if len(hosted) == 0 {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT repository,split_part(path,'/',1) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=ANY($2::text[]) AND media_type=$3 AND split_part(path,'/',1)=ANY($4::text[])`,
			i.Tenant, hosted, SkillsPackageMedia, slugs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var member, slug string
			if err := rows.Scan(&member, &slug); err != nil {
				return err
			}
			if slices.Contains(MembersForPath(group, slug+"/"), member) {
				out[slug] = true
			}
		}
		return rows.Err()
	})
	return out, err
}

// SkillsSlugMatches reports whether a skill version matches a search query
// by slug, display name or summary, case-insensitively.
func SkillsSlugMatches(v SkillsVersion, query string) bool {
	query = strings.ToLower(query)
	return strings.Contains(v.Slug, query) || strings.Contains(strings.ToLower(v.DisplayName), query) || strings.Contains(strings.ToLower(v.Summary), query)
}
