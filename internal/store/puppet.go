// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"regexp"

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

// PuppetReleases lists a module's consumable releases under current
// decisions, review and lifecycle.
func (s *Store) PuppetReleases(ctx context.Context, i Identity, repo, owner, name string, limit int) ([]Artifact, error) {
	var out []Artifact
	if limit < 1 {
		return nil, ErrMetadataLimit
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
 WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $5`,
			repo, "v3/files/"+owner+"-"+name+"-", PuppetArchiveMedia, r.RequireReview, limit+1, 2*puppetmod.MaxMetadataBytes)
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
	return out, err
}
