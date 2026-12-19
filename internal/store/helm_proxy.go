// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/helmchart"
	"github.com/jackc/pgx/v5"
)

// HelmProxyCatalogPath holds the parsed upstream index. Archive locators are
// sha256/DIGEST/NAME-VERSION.tgz, so a download binds the digest the
// upstream index advertised when the proxy admitted it.
const HelmProxyCatalogPath = HelmFormat + "-catalog/index"
const HelmProxyCatalogMedia = "application/vnd.cratectl.helm.catalog+json"
const helmProxyCatalogLimit = 16 << 20

// HelmProxyEntry is one upstream chart version bound to its archive digest and
// to an archive URL inside the configured source.
type HelmProxyEntry struct {
	Chart   helmchart.Chart `json:"chart"`
	Digest  string          `json:"digest"`
	URL     string          `json:"url"`
	Created string          `json:"created,omitempty"`
}

func (e HelmProxyEntry) Valid(path string) bool {
	coordinate, ok := helmchart.ParsePath(path)
	if !ok || !e.Chart.ValidFor(coordinate) || !uploadDigest.MatchString(e.Digest) || len(e.URL) > 2048 || len(e.Created) > 64 {
		return false
	}
	u, err := url.Parse(e.URL)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && u.Fragment == ""
}

// Binds reports whether inspected archive metadata is the chart the index
// advertised. Resolution-relevant fields must agree exactly.
func (e HelmProxyEntry) Binds(chart helmchart.Chart) bool {
	return chart.Name == e.Chart.Name && chart.Version == e.Chart.Version && chart.APIVersion == e.Chart.APIVersion &&
		chart.Type == e.Chart.Type && chart.KubeVersion == e.Chart.KubeVersion && slices.EqualFunc(chart.Dependencies, e.Chart.Dependencies,
		func(a, b helmchart.Dependency) bool {
			return a.Name == b.Name && a.Version == b.Version && a.Repository == b.Repository && a.Condition == b.Condition &&
				a.Alias == b.Alias && slices.Equal(a.Tags, b.Tags)
		})
}

type HelmProxyAdmission struct {
	CatalogDigest string
	Generations   []NativeAdmission
}

func DecodeHelmProxyCatalog(a Artifact, limit int) (map[string]HelmProxyEntry, error) {
	var entries map[string]HelmProxyEntry
	if a.Path != HelmProxyCatalogPath || a.MediaType != HelmProxyCatalogMedia || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) == 0 || len(a.Metadata) > helmProxyCatalogLimit || json.Unmarshal(a.Metadata, &entries) != nil ||
		entries == nil || len(entries) > min(limit, helmchart.MaxIndexEntries) {
		return nil, ErrConflict
	}
	for path, entry := range entries {
		if !entry.Valid(path) {
			return nil, ErrConflict
		}
	}
	return entries, nil
}

func validateHelmProxyArchive(a Artifact) (HelmChart, error) {
	coordinate, digest, ok := helmchart.ParsePinnedPath(a.Path)
	if !ok || a.Digest != digest {
		return HelmChart{}, ErrConflict
	}
	a.Path = coordinate.Path()
	return ValidateHelmArtifact(a)
}

// validateHelmProxyProvenance checks a cached upstream provenance file at
// sha256/DIGEST/NAME-VERSION.tgz.prov: it binds exactly the pinned digest.
func validateHelmProxyProvenance(a Artifact) (HelmProvenance, error) {
	coordinate, digest, ok := helmchart.ParsePinnedProvenancePath(a.Path)
	if !ok {
		return HelmProvenance{}, ErrConflict
	}
	a.Path = coordinate.Path() + helmchart.ProvenanceSuffix
	p, err := ValidateHelmProvenanceArtifact(a)
	if err == nil && p.ChartDigest != digest {
		err = ErrConflict
	}
	return p, err
}

func checkHelmProxySource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != HelmFormat || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func checkHelmProxyGeneration(ctx context.Context, tx pgx.Tx, repo Repository, path string, admissions []NativeAdmission) error {
	state, err := nativeCatalogRetrieval(ctx, tx, repo.Name, path)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSourceChanged
	}
	if err != nil {
		return err
	}
	// A request may serve the generation it observed: a fresh one, one it
	// filled or revalidated, or within the stale window one whose refresh
	// failed transiently (ADR 0081).
	ready := state.State == "ready" && (state.Fresh() || nativeGenerationAdmitted(state, admissions, false))
	stale := state.State == "failed" && state.StalePermitted() && nativeGenerationAdmitted(state, admissions, true)
	if state.SourceRevision != repo.SourceRevision || !ready && !stale {
		return ErrSourceChanged
	}
	return nil
}

func helmProxyCatalog(ctx context.Context, tx pgx.Tx, repo Repository, expected string, limit int) (map[string]HelmProxyEntry, error) {
	budget := repositoryReadBudget(repo)
	budget.sqlMetadataBytes = helmProxyCatalogLimit
	a, err := readArtifact(ctx, tx, repo.Name, HelmProxyCatalogPath, false, budget)
	if err != nil {
		return nil, err
	}
	if a.Digest != expected {
		return nil, ErrSourceChanged
	}
	return DecodeHelmProxyCatalog(a, limit)
}

// HelmProxyIndex applies current digest decisions to one catalog admitted by
// the caller and advertises only digest-pinned archive locators.
//
// With review set only allowed cached versions are listed whatever the
// proxy's own policy, as a reviewed group reading a proxy member does.
func (s *Store) HelmProxyIndex(ctx context.Context, i Identity, repo Repository, expected string, limit int, admissions []NativeAdmission, review bool) ([]HelmIndexEntry, error) {
	var entries []HelmIndexEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = entries[:0]
		current, err := checkHelmProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if err := checkHelmProxyGeneration(ctx, tx, current, HelmProxyCatalogPath, admissions); err != nil {
			return err
		}
		catalog, err := helmProxyCatalog(ctx, tx, current, expected, limit)
		if err != nil {
			return err
		}
		files := make([]string, 0, len(catalog))
		for file := range catalog {
			files = append(files, file)
		}
		slices.Sort(files)
		paths, digests := make([]string, 0, len(files)), make([]string, 0, len(files))
		for _, file := range files {
			entry := catalog[file]
			coordinate, _ := helmchart.ParsePath(file)
			paths = append(paths, coordinate.PinnedPath(entry.Digest))
			digests = append(digests, entry.Digest)
		}
		rows, err := tx.Query(ctx, `SELECT requested.position
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS requested(path,digest,position)
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($3,$4,requested.path,$5)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($3,$4,requested.digest)
LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($3,$4,requested.path)
LEFT JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($3,$4,requested.path,$5)
WHERE NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cached.state IN ('negative','failed') AND cached.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=requested.digest AND a.metadata->>'archive_validated'='true'))
 AND (NOT $6::boolean OR (COALESCE(d.decision,a.decision)='allowed' AND a.path IS NOT NULL AND cached.state='ready'))
ORDER BY requested.position`, paths, digests, i.Tenant, current.Name, current.SourceRevision, current.RequireReview || review)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var position int
			if err := rows.Scan(&position); err != nil {
				return err
			}
			if position < 1 || position > len(files) {
				return ErrConflict
			}
			entry := catalog[files[position-1]]
			created, _ := time.Parse(time.RFC3339Nano, entry.Created)
			entries = append(entries, HelmIndexEntry{Chart: entry.Chart, Path: paths[position-1], Digest: entry.Digest, Created: created})
		}
		return rows.Err()
	})
	return entries, err
}

// helmProxyBinding returns the admitted catalog's entry for a pinned archive
// locator, or for the archive of a pinned provenance locator, whose file is
// bound by the same entry and withheld when the archive is deleted or denied.
func helmProxyBinding(ctx context.Context, tx pgx.Tx, repo Repository, path, expected string, admissions []NativeAdmission) (HelmProxyEntry, error) {
	archive := strings.TrimSuffix(path, helmchart.ProvenanceSuffix)
	coordinate, digest, valid := helmchart.ParsePinnedPath(archive)
	if !valid {
		return HelmProxyEntry{}, ErrNotFound
	}
	for _, subject := range slices.Compact([]string{archive, path}) {
		if err := notDeletedInTx(ctx, tx, repo.Name, subject); err != nil {
			return HelmProxyEntry{}, err
		}
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`,
		repo.Name, digest).Scan(&denied); err != nil {
		return HelmProxyEntry{}, err
	}
	if denied {
		return HelmProxyEntry{}, ErrDenied
	}
	if err := checkHelmProxyGeneration(ctx, tx, repo, HelmProxyCatalogPath, admissions); err != nil {
		return HelmProxyEntry{}, err
	}
	var current string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.digest,
 CASE WHEN octet_length((a.metadata->$4::text)::text)<=$5 THEN a.metadata->$4::text ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.path=$2 AND a.source_revision=$3 AND a.media_type=$6
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'`,
		repo.Name, HelmProxyCatalogPath, repo.SourceRevision, coordinate.Path(), helmMetadataLimit, HelmProxyCatalogMedia).Scan(&current, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return HelmProxyEntry{}, ErrSourceChanged
	}
	if err != nil {
		return HelmProxyEntry{}, err
	}
	if current != expected {
		return HelmProxyEntry{}, ErrSourceChanged
	}
	if len(raw) == 0 {
		return HelmProxyEntry{}, ErrNotFound
	}
	var entry HelmProxyEntry
	if json.Unmarshal(raw, &entry) != nil || !entry.Valid(coordinate.Path()) {
		return HelmProxyEntry{}, ErrConflict
	}
	if entry.Digest != digest {
		return HelmProxyEntry{}, ErrNotFound
	}
	return entry, nil
}

func (s *Store) HelmProxyBinding(ctx context.Context, i Identity, repo Repository, path, expected string, admissions []NativeAdmission) (HelmProxyEntry, error) {
	var entry HelmProxyEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkHelmProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entry, err = helmProxyBinding(ctx, tx, current, path, expected, admissions)
		return err
	})
	return entry, err
}

// HelmProxyArtifact reads a cached archive. With an expected catalog digest it
// also proves the archive is still the version that catalog advertises.
func (s *Store) HelmProxyArtifact(ctx context.Context, i Identity, repo Repository, path, expected string, admissions []NativeAdmission) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkHelmProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if err := checkHelmProxyGeneration(ctx, tx, current, path, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = helmMetadataLimit
		a, err = readArtifact(ctx, tx, current.Name, path, current.RequireReview, budget)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, helmchart.ProvenanceSuffix) {
			if _, err := validateHelmProxyProvenance(a); err != nil || expected == "" {
				return err
			}
			_, err = helmProxyBinding(ctx, tx, current, path, expected, admissions)
			return err
		}
		chart, err := validateHelmProxyArchive(a)
		if err != nil || expected == "" {
			return err
		}
		entry, err := helmProxyBinding(ctx, tx, current, path, expected, admissions)
		if err != nil {
			return err
		}
		if !entry.Binds(chart.Chart) {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

func validateHelmRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	if lease.Path == HelmProxyCatalogPath {
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Metadata: result.Metadata}
		_, err := DecodeHelmProxyCatalog(a, helmchart.MaxIndexEntries)
		return err
	}
	if result.HelmProxy == nil || !uploadDigest.MatchString(result.HelmProxy.CatalogDigest) {
		return ErrConflict
	}
	entry, err := helmProxyBinding(ctx, tx, repo, lease.Path, result.HelmProxy.CatalogDigest, result.HelmProxy.Generations)
	if err != nil || result.Status == 304 {
		return err
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	if strings.HasSuffix(lease.Path, helmchart.ProvenanceSuffix) {
		_, err := validateHelmProxyProvenance(a)
		return err
	}
	chart, err := validateHelmProxyArchive(a)
	if err != nil || !entry.Binds(chart.Chart) {
		return ErrConflict
	}
	return nil
}
