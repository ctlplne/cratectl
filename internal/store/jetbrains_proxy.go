// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/jetbrains"
	"github.com/jackc/pgx/v5"
)

const JetBrainsCatalogMedia = "application/vnd.cratectl.jetbrains.catalog+json"

// Each product/build query has its own validators and generation. Only
// canonical build numbers and the default feed can address catalog rows.
func JetBrainsCatalogPath(build string) string {
	if build == "" {
		build = "default"
	}
	return JetBrainsFormat + "-catalog/" + build
}

func JetBrainsCatalogName(path string) (string, bool) {
	key, ok := strings.CutPrefix(path, JetBrainsFormat+"-catalog/")
	if !ok {
		return "", false
	}
	_, valid := jetbrains.Build(key)
	return key, key == "default" || valid
}

type JetBrainsAdmission struct {
	CatalogPath, CatalogDigest string
	Generations                []NativeAdmission
}

func decodeJetBrainsCatalog(a Artifact, limit int) (map[string]jetbrains.Remote, error) {
	key, ok := JetBrainsCatalogName(a.Path)
	var entries map[string]jetbrains.Remote
	if !ok || a.MediaType != JetBrainsCatalogMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) > jetbrains.MaxCatalogBytes ||
		json.Unmarshal(a.Metadata, &entries) != nil || len(entries) == 0 {
		return nil, ErrConflict
	}
	if len(entries) > min(limit, jetbrains.MaxCatalogEntries) {
		return nil, ErrMetadataLimit
	}
	build, _ := jetbrains.Build(key)
	ids := map[string]bool{}
	for path, e := range entries {
		if !e.Valid() || path != e.Path() || ids[e.ID] || key != "default" && !e.Supports(build) {
			return nil, ErrConflict
		}
		ids[e.ID] = true
	}
	return entries, nil
}

func jetBrainsCurrentProxy(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != JetBrainsFormat || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func jetBrainsCurrentCatalog(ctx context.Context, tx pgx.Tx, r Repository, plan JetBrainsAdmission, limit int) (map[string]jetbrains.Remote, error) {
	if _, ok := JetBrainsCatalogName(plan.CatalogPath); !ok || !uploadDigest.MatchString(plan.CatalogDigest) {
		return nil, ErrConflict
	}
	if err := checkHelmProxyGeneration(ctx, tx, r, plan.CatalogPath, plan.Generations); err != nil {
		return nil, err
	}
	b := repositoryReadBudget(r)
	b.sqlMetadataBytes = jetbrains.MaxCatalogBytes
	a, err := readArtifact(ctx, tx, r.Name, plan.CatalogPath, false, b)
	if err != nil {
		return nil, err
	}
	if a.Digest != plan.CatalogDigest {
		return nil, ErrSourceChanged
	}
	return decodeJetBrainsCatalog(a, limit)
}

// JetBrainsProxyIndex enforces both the current catalog binding and
// local digest decisions in one read snapshot. Never reveal an unapproved
// file under review.
func (s *Store) JetBrainsProxyIndex(ctx context.Context, i Identity, repo Repository, plan JetBrainsAdmission, limit int) ([]JetBrainsEntry, error) {
	var out []JetBrainsEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := jetBrainsCurrentProxy(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entries, err := jetBrainsCurrentCatalog(ctx, tx, r, plan, limit)
		if err != nil {
			return err
		}
		paths := slices.Sorted(maps.Keys(entries))
		digests := make([]string, len(paths))
		for n, path := range paths {
			digests[n] = entries[path].Digest
		}
		rows, err := tx.Query(ctx, `SELECT requested.position
 FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS requested(path,digest,position)
 LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($3,$4,requested.path,$5)
 LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($3,$4,requested.digest)
 LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($3,$4,requested.path)
 LEFT JOIN cratectl.retrievals cache ON (cache.tenant,cache.repository,cache.path,cache.source_revision)=($3,$4,requested.path,$5)
 WHERE NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cache.state IN ('negative','failed') AND cache.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=requested.digest AND a.metadata->>'jetbrains_validated'='true'))
 AND NOT EXISTS (SELECT 1 FROM cratectl.artifacts other WHERE (other.tenant,other.repository,other.path)=
 ($3,$4,left(requested.path,-4)||CASE WHEN right(requested.path,4)='.jar' THEN '.zip' ELSE '.jar' END))
 AND (NOT $6::boolean OR (a.path IS NOT NULL AND COALESCE(d.decision,a.decision)='allowed'))
 ORDER BY requested.position`, paths, digests, i.Tenant, r.Name, r.SourceRevision, r.RequireReview)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pos int
			if err := rows.Scan(&pos); err != nil {
				return err
			}
			if pos < 1 || pos > len(paths) {
				return ErrConflict
			}
			remote := entries[paths[pos-1]]
			out = append(out, JetBrainsEntry{Plugin: remote.Plugin, Digest: remote.Digest})
		}
		return rows.Err()
	})
	if err == nil && len(out) == 0 {
		err = ErrNotFound
	}
	return out, err
}

func jetBrainsBinding(ctx context.Context, tx pgx.Tx, r Repository, path string, plan JetBrainsAdmission) (jetbrains.Remote, error) {
	// Fetch only the requested entry at each checkpoint. Re-reading a
	// multi-megabyte index for every file would multiply the parser budget.
	key, ok := JetBrainsCatalogName(plan.CatalogPath)
	if !ok || !uploadDigest.MatchString(plan.CatalogDigest) {
		return jetbrains.Remote{}, ErrConflict
	}
	if err := checkHelmProxyGeneration(ctx, tx, r, plan.CatalogPath, plan.Generations); err != nil {
		return jetbrains.Remote{}, err
	}
	var raw []byte
	var current string
	err := tx.QueryRow(ctx, `SELECT a.digest,
 CASE WHEN octet_length((a.metadata->$4::text)::text)<=$5 THEN a.metadata->$4::text ELSE NULL END
 FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.path=$2 AND a.source_revision=$3 AND a.media_type=$6
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'`,
		r.Name, plan.CatalogPath, r.SourceRevision, path, jetBrainsMetadataLimit, JetBrainsCatalogMedia).Scan(&current, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return jetbrains.Remote{}, ErrSourceChanged
	}
	if err != nil {
		return jetbrains.Remote{}, err
	}
	if current != plan.CatalogDigest {
		return jetbrains.Remote{}, ErrSourceChanged
	}
	if len(raw) == 0 {
		return jetbrains.Remote{}, ErrNotFound
	}
	var e jetbrains.Remote
	build, _ := jetbrains.Build(key)
	if json.Unmarshal(raw, &e) != nil || !e.Valid() || e.Path() != path || key != "default" && !e.Supports(build) {
		return jetbrains.Remote{}, ErrConflict
	}
	if err := notDeletedInTx(ctx, tx, r.Name, path); err != nil {
		return jetbrains.Remote{}, err
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`, r.Name, e.Digest).Scan(&denied); err != nil {
		return jetbrains.Remote{}, err
	}
	if denied {
		return jetbrains.Remote{}, ErrDenied
	}
	if err := jetBrainsTarget(ctx, tx, r.Name, e.Coordinate); err != nil {
		return jetbrains.Remote{}, err
	}
	var existing string
	err = tx.QueryRow(ctx, `SELECT left(digest,65) FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND source_revision=$3`, r.Name, path, r.SourceRevision).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return jetbrains.Remote{}, err
	}
	if err == nil && existing != e.Digest {
		return jetbrains.Remote{}, ErrConflict
	}
	return e, nil
}

func (s *Store) JetBrainsProxyBinding(ctx context.Context, i Identity, repo Repository, path string, plan JetBrainsAdmission) (jetbrains.Remote, error) {
	var e jetbrains.Remote
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := jetBrainsCurrentProxy(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		e, err = jetBrainsBinding(ctx, tx, r, path, plan)
		return err
	})
	return e, err
}

func (s *Store) JetBrainsProxyArtifact(ctx context.Context, i Identity, repo Repository, path string, plan *JetBrainsAdmission, admissions []NativeAdmission) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := jetBrainsCurrentProxy(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if err := checkHelmProxyGeneration(ctx, tx, r, path, admissions); err != nil {
			return err
		}
		b := repositoryReadBudget(r)
		b.sqlMetadataBytes = jetBrainsMetadataLimit
		a, err = readArtifact(ctx, tx, r.Name, path, r.RequireReview, b)
		if err != nil {
			return err
		}
		p, err := ValidateJetBrainsArtifact(a)
		if err != nil {
			return err
		}
		if plan == nil {
			return ErrConflict
		}
		e, err := jetBrainsBinding(ctx, tx, r, path, *plan)
		if err != nil {
			return err
		}
		if e.Digest != a.Digest || !e.Binds(p) {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

func validateJetBrainsRetrieval(ctx context.Context, tx pgx.Tx, r Repository, lease Retrieval, result RetrievalResult) error {
	if result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	if _, catalog := JetBrainsCatalogName(lease.Path); catalog {
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := decodeJetBrainsCatalog(Artifact{Path: lease.Path, Digest: result.Object.Digest, MediaType: result.MediaType, Metadata: result.Metadata}, jetbrains.MaxCatalogEntries)
		return err
	}
	if result.JetBrainsProxy == nil {
		return ErrConflict
	}
	e, err := jetBrainsBinding(ctx, tx, r, lease.Path, *result.JetBrainsProxy)
	if err != nil {
		return err
	}
	if result.Status == 304 {
		return nil
	}
	if result.Object == nil || result.Object.Digest != e.Digest {
		return ErrConflict
	}
	p, err := ValidateJetBrainsArtifact(Artifact{Path: lease.Path, Digest: result.Object.Digest, Size: result.Object.Size, MediaType: result.MediaType, Metadata: result.Metadata})
	if err != nil || !e.Binds(p) {
		return ErrConflict
	}
	return nil
}
