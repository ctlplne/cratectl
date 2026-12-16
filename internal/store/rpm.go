// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/rpm"
	"github.com/jackc/pgx/v5"
)

// Hosted and group RPM repositories (ADR 0124) store packages at their
// canonical Packages/ locations with repodata fragments rendered from the
// header at publication; repodata is assembled from current references.
const (
	RPMFormat        = "rpm"
	RPMMedia         = "application/x-rpm"
	rpmMetadataLimit = 8 << 20
)

// RPMPackage is a stored package's metadata.
type RPMPackage struct {
	NEVRA     string        `json:"nevra"`
	Fragments rpm.Fragments `json:"repodata"`
	Validated bool          `json:"rpm_validated"`
}

// RPMEntry is one consumable package in repodata.
type RPMEntry struct {
	Fragments rpm.Fragments
	Created   time.Time
}

// ValidateRPMArtifact checks a stored RPM reference.
func ValidateRPMArtifact(a Artifact) (RPMPackage, error) {
	var p RPMPackage
	if !rpm.ValidLocation(a.Path) || a.MediaType != RPMMedia || a.Size < 1 || a.Size > rpm.MaxPackageBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > rpmMetadataLimit || json.Unmarshal(a.Metadata, &p) != nil || !p.Validated || p.NEVRA == "" ||
		p.Fragments.Primary == "" || p.Fragments.Filelists == "" || p.Fragments.Other == "" {
		return p, ErrConflict
	}
	return p, nil
}

// PublishRPM commits one immutable package to a hosted RPM repository.
func (s *Store) PublishRPM(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateRPMArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "rpm.package.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != RPMFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

func rpmEntriesInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, limit int, byteLimit int64, seen map[string]bool, out []RPMEntry, used *int64) ([]RPMEntry, error) {
	rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.created_at,CASE WHEN octet_length(a.metadata::text)<=$5 THEN a.metadata ELSE NULL END FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path COLLATE "C" LIMIT $4`, repo, RPMMedia, review, limit+1, rpmMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a := Artifact{MediaType: RPMMedia}
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &created, &a.Metadata); err != nil {
			return nil, err
		}
		p, err := ValidateRPMArtifact(a)
		if err != nil {
			return nil, err
		}
		if seen[a.Path] {
			continue
		}
		seen[a.Path] = true
		if len(out) >= limit {
			return nil, ErrMetadataLimit
		}
		*used += int64(len(p.Fragments.Primary) + len(p.Fragments.Filelists) + len(p.Fragments.Other))
		if *used > byteLimit {
			return nil, ErrMetadataLimit
		}
		out = append(out, RPMEntry{Fragments: p.Fragments, Created: created})
	}
	return out, rows.Err()
}

// RPMIndex lists a hosted or group repository's consumable packages under
// current decisions, review and lifecycle. A group lists each location
// once, from the first member that holds it.
func (s *Store) RPMIndex(ctx context.Context, i Identity, repo string, groupRevision int64, limit int, byteLimit int64) ([]RPMEntry, error) {
	if limit < 1 || byteLimit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 100000)
	out := []RPMEntry{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != RPMFormat {
			return ErrConflict
		}
		seen := map[string]bool{}
		var used int64
		if r.Mode == "hosted" {
			out, err = rpmEntriesInTx(ctx, tx, r.Name, r.RequireReview, limit, byteLimit, seen, out, &used)
			return err
		}
		g, sources, err := hostedGroupInTx(ctx, tx, i, repo, RPMFormat, groupRevision)
		if err != nil {
			return err
		}
		for _, member := range g.Settings.Members {
			if out, err = rpmEntriesInTx(ctx, tx, member, g.RequireReview || sources[member].RequireReview, limit, byteLimit, seen, out, &used); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// RPMGroupPackage reads a package location from the first group member that
// holds it consumably.
func (s *Store) RPMGroupPackage(ctx context.Context, i Identity, group, path string, groupRevision int64) (Artifact, Repository, error) {
	var a Artifact
	var owner Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		g, sources, err := hostedGroupInTx(ctx, tx, i, group, RPMFormat, groupRevision)
		if err != nil {
			return err
		}
		for _, member := range g.Settings.Members {
			source := sources[member]
			budget := repositoryReadBudget(source)
			budget.sqlMetadataBytes = rpmMetadataLimit
			found, err := readArtifact(ctx, tx, member, path, g.RequireReview || source.RequireReview, budget)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if _, err := ValidateRPMArtifact(found); err != nil {
				return err
			}
			a, owner = found, source
			return nil
		}
		return ErrNotFound
	})
	return a, owner, err
}
