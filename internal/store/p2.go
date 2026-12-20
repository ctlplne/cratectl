// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"ctlplne.dev/cratectl/internal/p2"
	"github.com/jackc/pgx/v5"
)

// Hosted Eclipse p2 repositories (ADR 0149) serve the repository a
// customer builds (for example with Tycho, without xz compression):
// plugins/, features/ and binary/ artifacts, artifacts.jar, content.jar and
// p2.index. Artifacts are immutable; artifacts.jar may be published only
// when every artifact it lists is stored with the listed SHA-256 and size.
const (
	P2Format       = "p2"
	P2Media        = "application/java-archive"
	p2MetadataSize = 4 << 20
)

// P2Resource is a stored p2 file's metadata.
type P2Resource struct {
	Kind      string            `json:"p2_kind"`
	ID        string            `json:"id,omitempty"`
	Version   string            `json:"version,omitempty"`
	Artifacts map[string]int64  `json:"artifacts,omitempty"`
	Digests   map[string]string `json:"digests,omitempty"`
	Validated bool              `json:"p2_validated"`
}

// ValidateP2Artifact checks a stored p2 reference.
func ValidateP2Artifact(a Artifact) error {
	kind, id, version, ok := p2.Kind(a.Path)
	var m P2Resource
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.MediaType != P2Media || len(a.Metadata) > p2MetadataSize || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || m.Kind != kind {
		return ErrConflict
	}
	if (kind == "plugin" || kind == "feature" || kind == "binary") && (m.ID != id || m.Version != version || a.Size > p2.MaxArtifactBytes) {
		return ErrConflict
	}
	if (kind == "artifacts" || kind == "content" || kind == "index") && a.Size > p2.MaxIndexBytes {
		return ErrConflict
	}
	return nil
}

// PublishP2 commits a verified p2 file to a hosted repository.
func (s *Store) PublishP2(ctx context.Context, i Identity, repo string, a Artifact) error {
	if err := ValidateP2Artifact(a); err != nil {
		return err
	}
	var m P2Resource
	json.Unmarshal(a.Metadata, &m)
	_, err := s.MutateRepository(ctx, i, repo, "", "", "p2.file.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != P2Format || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		event := map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "kind": m.Kind}
		if m.Kind == "plugin" || m.Kind == "feature" || m.Kind == "binary" {
			if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
				return nil, 0, err
			}
			return event, 201, nil
		}
		if m.Kind == "artifacts" {
			for path, size := range m.Artifacts {
				var digest string
				var stored int64
				if err := notDeletedInTx(ctx, tx, repo, path); err != nil {
					return nil, 0, fmt.Errorf("%w: %s is retired", ErrConflict, path)
				}
				err := tx.QueryRow(ctx, `SELECT digest,size FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path).Scan(&digest, &stored)
				if errors.Is(err, pgx.ErrNoRows) || digest != m.Digests[path] || stored != size {
					return nil, 0, fmt.Errorf("%w: publish %s first, with the SHA-256 and size artifacts.xml lists", ErrConflict, path)
				}
				if err != nil {
					return nil, 0, err
				}
			}
		}
		sequence, err := nextEventSequence(ctx, tx, i)
		if err != nil {
			return nil, 0, err
		}
		replacement, err := prepareReferenceReplacement(ctx, tx, i, repo, a.Path, a.Digest, sequence)
		if err != nil {
			return nil, 0, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata) VALUES($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT(tenant,repository,path) DO UPDATE SET digest=excluded.digest,size=excluded.size,media_type=excluded.media_type,metadata=excluded.metadata,
decision=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.decision ELSE 'unassessed' END,
created_at=CASE WHEN cratectl.artifacts.digest=excluded.digest THEN cratectl.artifacts.created_at ELSE now() END`,
			i.Tenant, repo, a.Path, a.Digest, a.Size, a.MediaType, a.Metadata); err != nil {
			return nil, 0, err
		}
		if err = enqueueIntegrity(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		if replacement != nil {
			event["reference_replacement"] = replacement
		}
		return event, 201, nil
	})
	return err
}

// ValidateP2ProxyArtifact accepts a p2 proxy's cached upstream file.
func ValidateP2ProxyArtifact(a Artifact) error {
	_, kind, _, _, ok := p2.ProxyKind(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 || a.MediaType != P2Media || a.Size > p2.ProxyLimit(kind) {
		return ErrConflict
	}
	return nil
}

// P2Withheld returns which of the paths a hosted p2 repository's artifacts
// index lists a reader cannot read now: missing, retired, denied, or not yet
// allowed where review is required. Served indexes leave them out (ADR 0208).
func (s *Store) P2Withheld(ctx context.Context, i Identity, repo string, paths []string) (map[string]bool, error) {
	withheld := map[string]bool{}
	if len(paths) > 100000 {
		return nil, ErrMetadataLimit
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != P2Format || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT p FROM unnest($2::text[]) p WHERE NOT EXISTS (SELECT 1 FROM cratectl.artifacts a`+decisionJoin+nativeLifecycleJoin+
			`WHERE a.repository=$1 AND a.path=p AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3 OR COALESCE(d.decision,a.decision)='allowed'))`,
			repo, paths, r.RequireReview)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				return err
			}
			withheld[path] = true
		}
		return rows.Err()
	})
	return withheld, err
}

// P2HeldIDs returns the artifacts the named hosted p2 repositories hold in
// any state, as their kind's directory and id ("plugins/ID"): in a group the
// first member holding an id owns it, as ADR 0094 settled for Pub, so a
// later member's copy is never offered (ADR 0208).
func (s *Store) P2HeldIDs(ctx context.Context, i Identity, repos []string) (map[string]bool, error) {
	held := map[string]bool{}
	if len(repos) == 0 {
		return held, nil
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT split_part(a.path,'/',1)||'/'||(a.metadata->>'id') FROM cratectl.artifacts a JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository)
WHERE a.repository=ANY($1::text[]) AND r.format=$2 AND r.mode='hosted' AND a.media_type=$3 AND a.metadata->>'p2_kind' IN ('plugin','feature','binary') LIMIT 100001`, repos, P2Format, P2Media)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				return err
			}
			held[key] = true
		}
		if len(held) > 100000 {
			return ErrMetadataLimit
		}
		return rows.Err()
	})
	return held, err
}
