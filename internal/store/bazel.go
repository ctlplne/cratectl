// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/bazelreg"
	"github.com/jackc/pgx/v5"
)

// Hosted Bazel module registries (ADR 0112) store one source archive per
// module version; its metadata carries the archive's own MODULE.bazel.
const (
	BazelFormat       = "bazel"
	BazelArchiveMedia = "application/gzip"
)

// BazelModule is a stored archive's registry metadata.
type BazelModule struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	ModuleFile  string `json:"module_file"`
	StripPrefix string `json:"strip_prefix"`
	Validated   bool   `json:"archive_validated"`
}

// ValidateBazelArtifact checks a stored archive reference and its metadata.
func ValidateBazelArtifact(a Artifact) (BazelModule, error) {
	var m BazelModule
	c, ok := bazelreg.ParseArchivePath(a.Path)
	if !ok || a.MediaType != BazelArchiveMedia || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > bazelreg.MaxArchiveBytes ||
		len(a.Metadata) > 2*bazelreg.MaxModuleFileBytes || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated ||
		m.Name != c.Name || m.Version != c.Version || m.StripPrefix == "" || strings.ContainsAny(m.StripPrefix, "/\\\x00") || len(m.ModuleFile) > bazelreg.MaxModuleFileBytes {
		return BazelModule{}, ErrConflict
	}
	if name, version, ok := bazelreg.DeclaredModule([]byte(m.ModuleFile)); !ok || name != c.Name || version != c.Version {
		return BazelModule{}, ErrConflict
	}
	return m, nil
}

// PublishBazelModule commits one immutable module version.
func (s *Store) PublishBazelModule(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateBazelArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "bazel.module.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != BazelFormat || r.Mode != "hosted" {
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

func bazelRepositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	r, err := repositoryInTx(ctx, tx, i, repo, "read")
	if err != nil {
		return r, err
	}
	if r.Format != BazelFormat || r.Mode != "hosted" {
		return r, ErrConflict
	}
	return r, nil
}

// BazelVersions lists a module's versions whose archives are consumable under
// current decisions, review and lifecycle.
func (s *Store) BazelVersions(ctx context.Context, i Identity, repo, name string, limit int) ([]string, error) {
	if !bazelreg.ValidName(name) || limit < 1 {
		return nil, ErrNotFound
	}
	versions := []string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := bazelRepositoryInTx(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,2049) FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+` WHERE a.repository=$1 AND starts_with(a.path,$2) AND a.media_type=$3
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $4::boolean OR COALESCE(d.decision,a.decision)='allowed') ORDER BY a.path LIMIT $5`,
			repo, "archives/"+name+"/", BazelArchiveMedia, r.RequireReview, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			c, ok := bazelreg.ParseArchivePath(p)
			if !ok || c.Name != name {
				continue
			}
			if len(versions) >= limit {
				return ErrMetadataLimit
			}
			versions = append(versions, c.Version)
		}
		return rows.Err()
	})
	return versions, err
}

// BazelModuleArchive reads a consumable version's archive and metadata.
func (s *Store) BazelModuleArchive(ctx context.Context, i Identity, repo string, c bazelreg.Coordinate) (Artifact, BazelModule, error) {
	var a Artifact
	var m BazelModule
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := bazelRepositoryInTx(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = 2 * bazelreg.MaxModuleFileBytes
		a, err = readArtifact(ctx, tx, repo, bazelreg.ArchivePath(c), r.RequireReview, budget)
		if err != nil {
			return err
		}
		m, err = ValidateBazelArtifact(a)
		return err
	})
	if errors.Is(err, ErrConflict) {
		err = ErrNotFound
	}
	return a, m, err
}
