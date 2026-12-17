// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/skills"
	"github.com/jackc/pgx/v5"
)

// A Skills proxy (ADR 0158) keeps one admitted catalog per slug at
// skills-catalog/SLUG: the upstream skill's display name, owner, tags and
// versions. Each version's ZIP is cached at its hosted path once it is
// fetched and inspected, and is never replaced afterwards.
const (
	SkillsProxyCatalogMedia    = "application/vnd.cratectl.skills-catalog+json"
	SkillsProxyCatalogVersions = 2000
	skillsProxyCatalogLimit    = 2 << 20
)

// skillsProxyUnverified names the fill failures that mean the remote's bytes
// did not verify; such a version stays withdrawn until it fills.
var skillsProxyUnverified = []string{"upstream_archive_invalid", "upstream_integrity_failure", "upstream_skills_fingerprint_mismatch"}

func SkillsProxyCatalogPath(slug string) string { return SkillsFormat + "-catalog/" + slug }

// ParseSkillsProxyCatalogPath returns the slug of a catalog path.
func ParseSkillsProxyCatalogPath(p string) (string, bool) {
	slug, ok := strings.CutPrefix(p, SkillsFormat+"-catalog/")
	return slug, ok && skills.ValidSlug(slug)
}

// SkillsProxyCatalog is one upstream skill as the proxy admitted it.
type SkillsProxyCatalog struct {
	Slug        string                        `json:"slug"`
	DisplayName string                        `json:"display_name"`
	Summary     string                        `json:"summary,omitempty"`
	Owner       string                        `json:"owner"`
	Tags        map[string]string             `json:"tags"`
	Versions    map[string]SkillsProxyVersion `json:"versions"`
}

// SkillsProxyVersion is one upstream version's publication metadata.
type SkillsProxyVersion struct {
	Published int64  `json:"published_at"`
	Changelog string `json:"changelog"`
}

func (c SkillsProxyCatalog) valid(slug string) bool {
	if c.Slug != slug || c.DisplayName == "" || len(c.DisplayName) > 256 || c.Owner == "" || len(c.Owner) > 128 || len(c.Summary) > 1024 ||
		len(c.Tags) > 32 || len(c.Versions) == 0 || len(c.Versions) > SkillsProxyCatalogVersions {
		return false
	}
	for tag, version := range c.Tags {
		if !Name.MatchString(tag) {
			return false
		}
		if _, ok := c.Versions[version]; !ok {
			return false
		}
	}
	for version, v := range c.Versions {
		if !skills.ValidVersion(version) || v.Published < 1 || len(v.Changelog) > 64<<10 {
			return false
		}
	}
	return true
}

// DecodeSkillsProxyCatalog checks a stored catalog.
func DecodeSkillsProxyCatalog(a Artifact) (SkillsProxyCatalog, error) {
	var c SkillsProxyCatalog
	slug, ok := ParseSkillsProxyCatalogPath(a.Path)
	if !ok || a.MediaType != SkillsProxyCatalogMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) == 0 || len(a.Metadata) > skillsProxyCatalogLimit ||
		json.Unmarshal(a.Metadata, &c) != nil || !c.valid(slug) {
		return SkillsProxyCatalog{}, ErrConflict
	}
	return c, nil
}

// SkillsProxyEntry is the hosted-shape metadata of one catalog version as
// the proxy will store it.
func (c SkillsProxyCatalog) Entry(version string) (SkillsVersion, bool) {
	v, ok := c.Versions[version]
	if !ok {
		return SkillsVersion{}, false
	}
	tags := []string{}
	for tag, named := range c.Tags {
		if named == version {
			tags = append(tags, tag)
		}
	}
	return SkillsVersion{Slug: c.Slug, Version: version, DisplayName: c.DisplayName, Summary: c.Summary, Changelog: v.Changelog, Tags: tags,
		Owner: c.Owner, Published: v.Published}, true
}

// SkillsProxyWithdrawn reads the versions of one slug that the proxy holds
// back: denied or deleted cached ZIPs, and fills that failed or found
// nothing within the retry window.
func (s *Store) SkillsProxyWithdrawn(ctx context.Context, i Identity, repo, slug string, limit int) (ProxyWithdrawal, error) {
	if !skills.ValidSlug(slug) {
		return ProxyWithdrawal{}, ErrNotFound
	}
	return s.proxyWithdrawn(ctx, i, repo, SkillsFormat, slug+"/", skillsProxyUnverified, limit)
}

// SkillsProxyCached reads a cached ZIP of a proxy whatever its decision,
// review or lifecycle state. A fill uses it so a cached version is never
// fetched again; it is never served.
func (s *Store) SkillsProxyCached(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != SkillsFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		a, err = skillsProxyCachedInTx(ctx, tx, repo, path)
		return err
	})
	return a, err
}

func skillsProxyCachedInTx(ctx context.Context, tx pgx.Tx, repo, path string) (Artifact, error) {
	a := Artifact{Repository: repo, Path: path}
	err := tx.QueryRow(ctx, `SELECT left(digest,65),size,left(media_type,100),CASE WHEN octet_length(metadata::text)<=$3 THEN metadata ELSE NULL END
FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path, skillsMetadataLimit).Scan(&a.Digest, &a.Size, &a.MediaType, &a.Metadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	_, err = ValidateSkillsArtifact(a)
	return a, err
}

// SkillsProxyConsumable lists one slug's cached ZIPs that may be served now:
// at the current source revision, not deleted or denied, and allowed when
// the proxy requires review.
func (s *Store) SkillsProxyConsumable(ctx context.Context, i Identity, repo, slug string, limit int) (map[string]SkillsEntry, error) {
	out := map[string]SkillsEntry{}
	if !skills.ValidSlug(slug) || limit < 1 {
		return out, ErrNotFound
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != SkillsFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND a.source_revision=$7 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, SkillsPackageMedia, r.RequireReview, slug+"/", min(limit, 50000)+1, skillsMetadataLimit, r.SourceRevision)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(out) == min(limit, 50000) {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: SkillsPackageMedia}
			var created time.Time
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &created, &a.Metadata); err != nil {
				return err
			}
			v, err := ValidateSkillsArtifact(a)
			if err != nil {
				return err
			}
			out[v.Version] = SkillsEntry{Version: v, Digest: a.Digest, Size: a.Size, Created: created}
		}
		return rows.Err()
	})
	return out, err
}

// SkillsProxyCatalogs reads the catalogs a proxy holds at its current source
// revision, so search and browsing cover the skills fetched through it.
func (s *Store) SkillsProxyCatalogs(ctx context.Context, i Identity, repo string, limit int) ([]SkillsProxyCatalog, error) {
	var out []SkillsProxyCatalog
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != SkillsFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),CASE WHEN octet_length(a.metadata::text)<=$4 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND a.source_revision=$3 AND NOT COALESCE(nl.deleted,false)
ORDER BY a.path COLLATE "C" LIMIT $5`, repo, SkillsProxyCatalogMedia, r.SourceRevision, skillsProxyCatalogLimit, min(limit, 10000)+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(out) == min(limit, 10000) {
				return ErrMetadataLimit
			}
			a := Artifact{MediaType: SkillsProxyCatalogMedia}
			if err := rows.Scan(&a.Path, &a.Digest, &a.Metadata); err != nil {
				return err
			}
			c, err := DecodeSkillsProxyCatalog(a)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// validateSkillsRetrieval checks a filled catalog or ZIP in the completing
// transaction. A cached ZIP never changes.
func validateSkillsRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 {
		return nil
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	if _, ok := ParseSkillsProxyCatalogPath(lease.Path); ok {
		if result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := DecodeSkillsProxyCatalog(a)
		return err
	}
	if _, err := ValidateSkillsArtifact(a); err != nil {
		return err
	}
	cached, err := skillsProxyCachedInTx(ctx, tx, repo.Name, lease.Path)
	switch {
	case err == nil && cached.Digest != a.Digest:
		return ErrConflict
	case err != nil && !errors.Is(err, ErrNotFound):
		return err
	}
	return nil
}
