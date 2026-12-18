// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/url"
	"slices"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"github.com/jackc/pgx/v5"
)

// A Pub proxy keeps one admitted catalog per package at pub-catalog/NAME: the
// upstream listing's versions, each bound to the archive SHA-256 and URL it
// advertised. Archives are cached at pinned locators
// sha256/DIGEST/NAME-VERSION.tar.gz (ADR 0093).
const (
	PubProxyCatalogMedia = "application/vnd.cratectl.pub.catalog+json"
	pubProxyCatalogLimit = 16 << 20
)

func PubProxyCatalogPath(name string) string { return PubFormat + "-catalog/" + name }

// PubProxyEntry is one upstream version: its pubspec and the archive digest
// and source URL the listing advertised.
type PubProxyEntry struct {
	Pubspec   jsontext.Value `json:"pubspec"`
	Digest    string         `json:"digest"`
	URL       string         `json:"url"`
	Published string         `json:"published,omitempty"`
	Retracted bool           `json:"retracted,omitempty"`
}

func (e PubProxyEntry) Valid(name, version string) bool {
	spec, err := pubpkg.ParsePubspecJSON(e.Pubspec)
	if err != nil || spec.Name != name || spec.Version != version || !uploadDigest.MatchString(e.Digest) || len(e.URL) > 2048 || len(e.Published) > 64 {
		return false
	}
	u, err := url.Parse(e.URL)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && u.Fragment == ""
}

// PubProxyAdmission is the catalog a download was admitted against.
type PubProxyAdmission struct {
	CatalogDigest string
	Generations   []NativeAdmission
}

// PubProxyListed is one advertised version and its pinned locator.
type PubProxyListed struct {
	Version string
	Entry   PubProxyEntry
	Path    string
}

// DecodePubProxyCatalog checks a stored catalog: version to entry.
func DecodePubProxyCatalog(a Artifact, limit int) (map[string]PubProxyEntry, error) {
	name, ok := strings.CutPrefix(a.Path, PubFormat+"-catalog/")
	var entries map[string]PubProxyEntry
	if !ok || !pubpkg.ValidName(name) || a.MediaType != PubProxyCatalogMedia || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) == 0 || len(a.Metadata) > pubProxyCatalogLimit || json.Unmarshal(a.Metadata, &entries) != nil ||
		entries == nil || len(entries) > min(limit, pubpkg.MaxListingVersions) {
		return nil, ErrConflict
	}
	for version, entry := range entries {
		if !pubpkg.ValidVersion(version) || !entry.Valid(name, version) {
			return nil, ErrConflict
		}
	}
	return entries, nil
}

// validatePubProxyArchive checks a cached archive as a hosted one would be,
// at its pinned locator and digest.
func validatePubProxyArchive(a Artifact) (PubVersion, error) {
	name, version, digest, ok := pubpkg.ParsePinnedPath(a.Path)
	if !ok || a.Digest != digest {
		return PubVersion{}, ErrConflict
	}
	a.Path = pubpkg.ArchivePath(name, version)
	return ValidatePubArtifact(a)
}

func checkPubProxySource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != PubFormat || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func pubProxyCatalog(ctx context.Context, tx pgx.Tx, repo Repository, name, expected string, limit int) (map[string]PubProxyEntry, error) {
	budget := repositoryReadBudget(repo)
	budget.sqlMetadataBytes = pubProxyCatalogLimit
	a, err := readArtifact(ctx, tx, repo.Name, PubProxyCatalogPath(name), false, budget)
	if err != nil {
		return nil, err
	}
	if a.Digest != expected {
		return nil, ErrSourceChanged
	}
	return DecodePubProxyCatalog(a, limit)
}

// PubProxyVersions applies current digest decisions, lifecycle and review to
// one catalog admitted by the caller. Under review only allowed, cached
// archives are listed; a failed or negative fill hides its version until the
// retry window ends.
func (s *Store) PubProxyVersions(ctx context.Context, i Identity, repo Repository, name, expected string, limit int, admissions []NativeAdmission) ([]PubProxyListed, error) {
	var listed []PubProxyListed
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		listed = listed[:0]
		current, err := checkPubProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		// A group passes its proxy member with the group's review as well.
		current.RequireReview = current.RequireReview || repo.RequireReview
		if err := checkHelmProxyGeneration(ctx, tx, current, PubProxyCatalogPath(name), admissions); err != nil {
			return err
		}
		catalog, err := pubProxyCatalog(ctx, tx, current, name, expected, limit)
		if err != nil {
			return err
		}
		versions := make([]string, 0, len(catalog))
		for version := range catalog {
			versions = append(versions, version)
		}
		slices.Sort(versions)
		paths, digests := make([]string, 0, len(versions)), make([]string, 0, len(versions))
		for _, version := range versions {
			paths = append(paths, pubpkg.PinnedPath(name, version, catalog[version].Digest))
			digests = append(digests, catalog[version].Digest)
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
ORDER BY requested.position`, paths, digests, i.Tenant, current.Name, current.SourceRevision, current.RequireReview)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var position int
			if err := rows.Scan(&position); err != nil {
				return err
			}
			if position < 1 || position > len(versions) {
				return ErrConflict
			}
			version := versions[position-1]
			listed = append(listed, PubProxyListed{Version: version, Entry: catalog[version], Path: paths[position-1]})
		}
		return rows.Err()
	})
	return listed, err
}

func pubProxyBinding(ctx context.Context, tx pgx.Tx, repo Repository, path, expected string, admissions []NativeAdmission) (PubProxyEntry, error) {
	name, version, digest, valid := pubpkg.ParsePinnedPath(path)
	if !valid {
		return PubProxyEntry{}, ErrNotFound
	}
	if err := notDeletedInTx(ctx, tx, repo.Name, path); err != nil {
		return PubProxyEntry{}, err
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`,
		repo.Name, digest).Scan(&denied); err != nil {
		return PubProxyEntry{}, err
	}
	if denied {
		return PubProxyEntry{}, ErrDenied
	}
	catalogPath := PubProxyCatalogPath(name)
	if err := checkHelmProxyGeneration(ctx, tx, repo, catalogPath, admissions); err != nil {
		return PubProxyEntry{}, err
	}
	var current string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.digest,
 CASE WHEN octet_length((a.metadata->$4::text)::text)<=$5 THEN a.metadata->$4::text ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.path=$2 AND a.source_revision=$3 AND a.media_type=$6
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'`,
		repo.Name, catalogPath, repo.SourceRevision, version, pubMetadataLimit, PubProxyCatalogMedia).Scan(&current, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return PubProxyEntry{}, ErrSourceChanged
	}
	if err != nil {
		return PubProxyEntry{}, err
	}
	if current != expected {
		return PubProxyEntry{}, ErrSourceChanged
	}
	if len(raw) == 0 {
		return PubProxyEntry{}, ErrNotFound
	}
	var entry PubProxyEntry
	if json.Unmarshal(raw, &entry) != nil || !entry.Valid(name, version) {
		return PubProxyEntry{}, ErrConflict
	}
	if entry.Digest != digest {
		return PubProxyEntry{}, ErrNotFound
	}
	return entry, nil
}

// PubProxyBinding returns the catalog entry a pinned locator names, in the
// catalog generation the caller admitted.
func (s *Store) PubProxyBinding(ctx context.Context, i Identity, repo Repository, path, expected string, admissions []NativeAdmission) (PubProxyEntry, error) {
	var entry PubProxyEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkPubProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entry, err = pubProxyBinding(ctx, tx, current, path, expected, admissions)
		return err
	})
	return entry, err
}

// pubProxyBinds reports whether an inspected archive's pubspec is the one the
// listing advertised. The fields pub resolves with must agree exactly, as
// canonical JSON; other fields may render differently.
func pubProxyBinds(entry PubProxyEntry, v PubVersion) bool {
	var advertised, inspected map[string]jsontext.Value
	if json.Unmarshal(entry.Pubspec, &advertised) != nil || json.Unmarshal(v.Pubspec, &inspected) != nil {
		return false
	}
	for _, field := range []string{"name", "version", "environment", "dependencies"} {
		left, right := slices.Clone(advertised[field]), slices.Clone(inspected[field])
		if (left == nil) != (right == nil) {
			return false
		}
		if left != nil && (left.Canonicalize() != nil || right.Canonicalize() != nil || string(left) != string(right)) {
			return false
		}
	}
	return true
}

// PubProxyArtifact reads a cached archive. With an expected catalog digest it
// also proves the archive is still the version that catalog advertises.
func (s *Store) PubProxyArtifact(ctx context.Context, i Identity, repo Repository, path, expected string, admissions []NativeAdmission) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkPubProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		// A group passes its proxy member with the group's review as well.
		current.RequireReview = current.RequireReview || repo.RequireReview
		if err := checkHelmProxyGeneration(ctx, tx, current, path, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = pubMetadataLimit
		a, err = readArtifact(ctx, tx, current.Name, path, current.RequireReview, budget)
		if err != nil {
			return err
		}
		v, err := validatePubProxyArchive(a)
		if err != nil || expected == "" {
			return err
		}
		entry, err := pubProxyBinding(ctx, tx, current, path, expected, admissions)
		if err != nil {
			return err
		}
		if !pubProxyBinds(entry, v) {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

func validatePubRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	if strings.HasPrefix(lease.Path, PubFormat+"-catalog/") {
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Metadata: result.Metadata}
		_, err := DecodePubProxyCatalog(a, pubpkg.MaxListingVersions)
		return err
	}
	if result.PubProxy == nil || !uploadDigest.MatchString(result.PubProxy.CatalogDigest) {
		return ErrConflict
	}
	entry, err := pubProxyBinding(ctx, tx, repo, lease.Path, result.PubProxy.CatalogDigest, result.PubProxy.Generations)
	if err != nil || result.Status == 304 {
		return err
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	v, err := validatePubProxyArchive(a)
	if err != nil || !pubProxyBinds(entry, v) {
		return ErrConflict
	}
	return nil
}
