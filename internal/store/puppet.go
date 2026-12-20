// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/puppetmod"
	"github.com/jackc/pgx/v5"
)

// Hosted Puppet module repositories (ADR 0115) store one release archive per
// module version with its metadata.json document.
const (
	PuppetFormat       = "puppet"
	PuppetArchiveMedia = "application/gzip"
)

var puppetMD5 = regexp.MustCompile(`^[a-f0-9]{32}$`)

// PuppetRelease is a stored archive's Forge metadata.
type PuppetRelease struct {
	Metadata  json.RawMessage `json:"metadata"`
	MD5       string          `json:"md5"`
	Validated bool            `json:"archive_validated"`
}

// ValidatePuppetArtifact checks a stored release reference.
func ValidatePuppetArtifact(a Artifact) (PuppetRelease, error) {
	var r PuppetRelease
	c, ok := puppetmod.ParseFilePath(a.Path)
	if !ok || a.MediaType != PuppetArchiveMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > puppetmod.MaxArchiveBytes ||
		len(a.Metadata) > 2*puppetmod.MaxMetadataBytes || json.Unmarshal(a.Metadata, &r) != nil || !r.Validated || !puppetMD5.MatchString(r.MD5) {
		return PuppetRelease{}, ErrConflict
	}
	if _, err := puppetmod.Check(r.Metadata, c); err != nil {
		return PuppetRelease{}, ErrConflict
	}
	return r, nil
}

// PublishPuppetRelease commits one immutable release.
func (s *Store) PublishPuppetRelease(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidatePuppetArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "puppet.release.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != PuppetFormat || r.Mode != "hosted" {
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

// puppetGroupOwner returns the hosted member that owns a module in a group:
// its explicit namespace owner, or else the first hosted member holding any
// release of it, whatever that release's state. Proxy members answer only
// for modules no hosted member owns (ADR 0116).
func puppetGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, owner, name string) (string, error) {
	prefix := "v3/files/" + owner + "-" + name + "-"
	for _, member := range MembersForPath(group, PuppetGroupKey(owner, name)) {
		if sources[member].Mode != "hosted" {
			continue
		}
		var holds bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`,
			i.Tenant, member, prefix, PuppetArchiveMedia).Scan(&holds); err != nil {
			return "", err
		}
		if holds {
			return member, nil
		}
	}
	return "", ErrNotFound
}

// PuppetReleases lists a module's consumable releases under current
// decisions, review and lifecycle. For a group it lists the owning member's
// releases under the group's and the owner's review and returns that member.
func (s *Store) PuppetReleases(ctx context.Context, i Identity, repo, owner, name string, limit int) ([]Artifact, error) {
	out, _, err := s.puppetReleases(ctx, i, repo, owner, name, 0, limit)
	return out, err
}

// PuppetGroupReleases lists the owning member's consumable releases.
func (s *Store) PuppetGroupReleases(ctx context.Context, i Identity, group, owner, name string, groupRevision int64, limit int) ([]Artifact, Repository, error) {
	return s.puppetReleases(ctx, i, group, owner, name, groupRevision, limit)
}

// PuppetGroupArchive reads one release from the module's owning member.
func (s *Store) PuppetGroupArchive(ctx context.Context, i Identity, group, p string, groupRevision int64) (Artifact, Repository, error) {
	c, ok := puppetmod.ParseFilePath(p)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var source Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, PuppetFormat, groupRevision, true)
		if err != nil {
			return err
		}
		name, err := puppetGroupOwner(ctx, tx, i, g, sources, c.Owner, c.Name)
		if err != nil {
			return err
		}
		source = sources[name]
		budget := repositoryReadBudget(source)
		budget.sqlMetadataBytes = 2 * puppetmod.MaxMetadataBytes
		if a, err = readArtifact(ctx, tx, name, p, g.RequireReview || source.RequireReview, budget); err != nil {
			return err
		}
		_, err = ValidatePuppetArtifact(a)
		return err
	})
	return a, source, err
}

func (s *Store) puppetReleases(ctx context.Context, i Identity, repo, owner, name string, groupRevision int64, limit int) ([]Artifact, Repository, error) {
	var out []Artifact
	var source Repository
	if limit < 1 {
		return nil, source, ErrMetadataLimit
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		review := r.RequireReview
		target := repo
		switch {
		case r.Format == PuppetFormat && r.Mode == "group":
			g, sources, err := groupInTx(ctx, tx, i, repo, PuppetFormat, groupRevision, true)
			if err != nil {
				return err
			}
			if target, err = puppetGroupOwner(ctx, tx, i, g, sources, owner, name); err != nil {
				return err
			}
			source = sources[target]
			review = g.RequireReview || source.RequireReview
		case r.Format != PuppetFormat || r.Mode != "hosted":
			return ErrConflict
		default:
			source = r
		}
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $5`,
			target, "v3/files/"+owner+"-"+name+"-", PuppetArchiveMedia, review, limit+1, 2*puppetmod.MaxMetadataBytes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
				return err
			}
			if c, ok := puppetmod.ParseFilePath(a.Path); !ok || c.Owner != owner || c.Name != name {
				continue
			}
			if len(out) >= limit {
				return ErrMetadataLimit
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, source, err
}

// PuppetModuleSearch lists a hosted repository's consumable releases of the
// modules whose OWNER-NAME or metadata summary contains query, ignoring
// case, for the Forge's v3 module search. Current decisions, review and
// lifecycle apply as they do to every release listing; at most limit
// releases are read.
func (s *Store) PuppetModuleSearch(ctx context.Context, i Identity, repo, query string, limit int) ([]Artifact, error) {
	var out []Artifact
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	if len(query) > 256 || strings.ContainsRune(query, 0) {
		return nil, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != PuppetFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND starts_with(a.path,'v3/files/') AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND (strpos(lower(a.path),lower($4))>0 OR strpos(lower(COALESCE(a.metadata->'metadata'->>'summary','')),lower($4))>0)
 ORDER BY a.path LIMIT $5`, repo, PuppetArchiveMedia, r.RequireReview, query, limit+1, 2*puppetmod.MaxMetadataBytes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
				return err
			}
			if _, ok := puppetmod.ParseFilePath(a.Path); !ok {
				continue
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

// PuppetGroupKey is a module's namespace owner key in a group, OWNER/NAME/:
// an owner key of OWNER/ or OWNER/NAME/ selects its member.
func PuppetGroupKey(owner, name string) string { return owner + "/" + name + "/" }

// PuppetGroupProxies returns the proxy members that may answer for a module
// no hosted member owns, in member order. None is returned while a hosted
// member owns it.
func (s *Store) PuppetGroupProxies(ctx context.Context, i Identity, group, owner, name string, groupRevision int64) ([]Repository, error) {
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := groupInTx(ctx, tx, i, group, PuppetFormat, groupRevision, true)
		if err != nil {
			return err
		}
		if _, err := puppetGroupOwner(ctx, tx, i, g, sources, owner, name); !errors.Is(err, ErrNotFound) {
			return err
		}
		for _, member := range MembersForPath(g, PuppetGroupKey(owner, name)) {
			if source := sources[member]; source.Mode == "proxy" {
				proxies = append(proxies, source)
			}
		}
		return nil
	})
	return proxies, err
}
