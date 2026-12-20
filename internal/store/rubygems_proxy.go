// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"github.com/jackc/pgx/v5"
)

// A RubyGems proxy keeps the upstream versions index at
// rubygems-catalog/versions and one admitted catalog per gem at
// rubygems-catalog/info/NAME: the upstream info file's releases, each bound to
// the archive SHA-256 it advertised. Archives are cached at pinned locators
// sha256/DIGEST/NAME/FULL_NAME.gem (ADR 0097).
const (
	RubyGemsProxyCatalogMedia  = "application/vnd.cratectl.rubygems.catalog+json"
	RubyGemsProxyVersionsMedia = "text/plain"
	RubyGemsProxyVersionsPath  = RubyGemsFormat + "-catalog/versions"
	rubyGemsProxyCatalogLimit  = 16 << 20
)

func RubyGemsProxyCatalogPath(name string) string { return RubyGemsFormat + "-catalog/info/" + name }

// RubyGemsReleaseKey names one release in a catalog: VERSION or
// VERSION-PLATFORM.
func RubyGemsReleaseKey(tuple rubygem.NameTuple) string {
	if tuple.Platform == "" {
		return tuple.Version
	}
	return tuple.Version + "-" + tuple.Platform
}

// RubyGemsProxyVersions is the stored versions index's record.
type RubyGemsProxyVersions struct {
	Gems int `json:"gems"`
}

// RubyGemsProxyAdmission is the catalog a download was admitted against.
type RubyGemsProxyAdmission struct {
	CatalogDigest string
	Generations   []NativeAdmission
}

// RubyGemsProxyListed is one advertised release and its pinned locator.
type RubyGemsProxyListed struct {
	Entry rubygem.InfoEntry
	Path  string
}

// DecodeRubyGemsProxyCatalog checks a stored catalog: release key to entry.
func DecodeRubyGemsProxyCatalog(a Artifact, limit int) (map[string]rubygem.InfoEntry, error) {
	name, ok := strings.CutPrefix(a.Path, RubyGemsFormat+"-catalog/info/")
	var entries map[string]rubygem.InfoEntry
	if !ok || !rubygem.ValidName(name) || a.MediaType != RubyGemsProxyCatalogMedia || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) == 0 || len(a.Metadata) > rubyGemsProxyCatalogLimit || json.Unmarshal(a.Metadata, &entries) != nil ||
		entries == nil || len(entries) > min(limit, rubygem.MaxInfoVersions) {
		return nil, ErrConflict
	}
	for key, entry := range entries {
		if !entry.Valid() || RubyGemsReleaseKey(entry.Tuple(name)) != key {
			return nil, ErrConflict
		}
	}
	return entries, nil
}

// DecodeRubyGemsProxyVersions checks the stored versions index record. The
// index bytes themselves were checked line by line when they were staged.
func DecodeRubyGemsProxyVersions(a Artifact) (RubyGemsProxyVersions, error) {
	var record RubyGemsProxyVersions
	if a.Path != RubyGemsProxyVersionsPath || a.MediaType != RubyGemsProxyVersionsMedia || !uploadDigest.MatchString(a.Digest) ||
		a.Size < 4 || a.Size > rubygem.MaxVersionsBytes || len(a.Metadata) > 256 || json.Unmarshal(a.Metadata, &record) != nil || record.Gems < 0 {
		return RubyGemsProxyVersions{}, ErrConflict
	}
	return record, nil
}

// validateRubyGemsProxyArchive checks a cached archive as a hosted one would
// be, at its pinned locator and digest.
func validateRubyGemsProxyArchive(a Artifact) (RubyGem, error) {
	tuple, digest, ok := rubygem.ParsePinnedPath(a.Path)
	if !ok || a.Digest != digest {
		return RubyGem{}, ErrConflict
	}
	a.Path = rubygem.GemDirectory + tuple.FullName() + ".gem"
	return ValidateRubyGemArtifact(a)
}

func checkRubyGemsProxySource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != RubyGemsFormat || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func rubyGemsProxyCatalog(ctx context.Context, tx pgx.Tx, repo Repository, name, expected string, limit int) (map[string]rubygem.InfoEntry, error) {
	budget := repositoryReadBudget(repo)
	budget.sqlMetadataBytes = rubyGemsProxyCatalogLimit
	a, err := readArtifact(ctx, tx, repo.Name, RubyGemsProxyCatalogPath(name), false, budget)
	if err != nil {
		return nil, err
	}
	if a.Digest != expected {
		return nil, ErrSourceChanged
	}
	return DecodeRubyGemsProxyCatalog(a, limit)
}

// RubyGemsProxyReleases applies current digest decisions, lifecycle and
// review to one catalog admitted by the caller, in RubyGems version order.
// Under the proxy's own review, allowed cached archives are listed, and so
// are releases never stored under any source revision: the first request
// stores one for review and is refused, as for npm, PyPI and Cargo (ADR
// 0173). A stored release not yet allowed is withheld. A failed or negative
// fill hides its release until the retry window ends.
//
// With review set only allowed cached releases are listed whatever the
// proxy's own policy, as a reviewed group reading a proxy member does.
func (s *Store) RubyGemsProxyReleases(ctx context.Context, i Identity, repo Repository, name, expected string, limit int, admissions []NativeAdmission, review bool) ([]RubyGemsProxyListed, error) {
	var listed []RubyGemsProxyListed
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		listed = listed[:0]
		current, err := checkRubyGemsProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if err := checkHelmProxyGeneration(ctx, tx, current, RubyGemsProxyCatalogPath(name), admissions); err != nil {
			return err
		}
		catalog, err := rubyGemsProxyCatalog(ctx, tx, current, name, expected, limit)
		if err != nil {
			return err
		}
		entries := make([]rubygem.InfoEntry, 0, len(catalog))
		for _, entry := range catalog {
			entries = append(entries, entry)
		}
		slices.SortFunc(entries, func(a, b rubygem.InfoEntry) int {
			if order := rubygem.CompareVersions(a.Version, b.Version); order != 0 {
				return order
			}
			return strings.Compare(a.Platform, b.Platform)
		})
		paths, digests := make([]string, 0, len(entries)), make([]string, 0, len(entries))
		for _, entry := range entries {
			paths = append(paths, rubygem.PinnedPath(entry.Tuple(name), entry.Checksum))
			digests = append(digests, entry.Checksum)
		}
		rows, err := tx.Query(ctx, `SELECT requested.position,CASE WHEN a.path IS NULL THEN NULL ELSE COALESCE(a.metadata->'signature','null'::jsonb) END
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS requested(path,digest,position)
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($3,$4,requested.path,$5)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($3,$4,requested.digest)
LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($3,$4,requested.path)
LEFT JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($3,$4,requested.path,$5)
WHERE NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cached.state IN ('negative','failed') AND cached.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=requested.digest AND a.metadata->>'archive_validated'='true'))
 AND (NOT $6::boolean OR (COALESCE(d.decision,a.decision)='allowed' AND a.path IS NOT NULL AND cached.state='ready')
  OR NOT $7::boolean AND NOT EXISTS(SELECT 1 FROM cratectl.artifacts x WHERE x.tenant=$3 AND x.repository=$4 AND x.path=requested.path))
ORDER BY requested.position`, paths, digests, i.Tenant, current.Name, current.SourceRevision, current.RequireReview || review, review)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var position int
			var signature []byte
			if err := rows.Scan(&position, &signature); err != nil {
				return err
			}
			if position < 1 || position > len(entries) {
				return ErrConflict
			}
			// A stored release is listed while the proxy's current signature
			// policy admits it (ADR 0218); one never stored is verified when
			// it is first cached.
			if signature != nil && !rubyGemsStoredAdmitted(current.Settings.SignaturePolicy, signature) {
				continue
			}
			listed = append(listed, RubyGemsProxyListed{Entry: entries[position-1], Path: paths[position-1]})
		}
		return rows.Err()
	})
	return listed, err
}

// maxRubyGemsProxyWithheld bounds the releases one versions index can
// withhold.
const maxRubyGemsProxyWithheld = 100000

// RubyGemsProxyWithheld lists the releases a proxy's info files withhold
// because of what it holds, keyed by gem name and VERSION or
// VERSION-PLATFORM: those whose pinned archive was deleted, whose digest is
// denied, whose last fill failed within its window, whose stored bytes are
// not the validated advertised archive, or, under review, that are stored
// but not allowed. It applies RubyGemsProxyReleases' rule to every pinned
// locator the proxy holds a row for; a release it holds nothing for is
// listed as the upstream lists it (ADR 0217).
func (s *Store) RubyGemsProxyWithheld(ctx context.Context, i Identity, repo Repository) (map[string]map[string]bool, error) {
	withheld := map[string]map[string]bool{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		clear(withheld)
		current, err := checkRubyGemsProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		const pinned = `'^sha256/[0-9a-f]{64}/[^/]+/[^/]+\.gem$'`
		rows, err := tx.Query(ctx, `WITH candidates AS (
 SELECT path FROM cratectl.artifacts WHERE tenant=$1 AND repository=$2 AND path ~ `+pinned+`
 UNION SELECT path FROM cratectl.artifact_lifecycle WHERE tenant=$1 AND repository=$2 AND deleted AND path ~ `+pinned+`
 UNION SELECT path FROM cratectl.retrievals WHERE tenant=$1 AND repository=$2 AND source_revision=$3 AND state IN ('negative','failed') AND path ~ `+pinned+`)
SELECT left(c.path,2049) FROM candidates c
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($1,$2,c.path,$3)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($1,$2,split_part(c.path,'/',2))
LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($1,$2,c.path)
LEFT JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($1,$2,c.path,$3)
WHERE NOT (NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cached.state IN ('negative','failed') AND cached.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=split_part(c.path,'/',2) AND a.metadata->>'archive_validated'='true'))
 AND (NOT $4::boolean OR (COALESCE(d.decision,a.decision)='allowed' AND a.path IS NOT NULL AND cached.state='ready')
  OR NOT EXISTS(SELECT 1 FROM cratectl.artifacts x WHERE x.tenant=$1 AND x.repository=$2 AND x.path=c.path)))
ORDER BY c.path COLLATE "C" LIMIT $5`, i.Tenant, current.Name, current.SourceRevision, current.RequireReview, maxRubyGemsProxyWithheld+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				return err
			}
			if count++; count > maxRubyGemsProxyWithheld {
				return ErrMetadataLimit
			}
			tuple, _, ok := rubygem.ParsePinnedPath(path)
			if !ok {
				continue
			}
			if withheld[tuple.Name] == nil {
				withheld[tuple.Name] = map[string]bool{}
			}
			withheld[tuple.Name][RubyGemsReleaseKey(tuple)] = true
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		// Stored releases the proxy's current signature policy no longer
		// admits are withheld too (ADR 0218).
		policy := current.Settings.SignaturePolicy
		if policy == nil || len(policy.RubyGemsCertificates) == 0 {
			return nil
		}
		stored, err := tx.Query(ctx, `SELECT left(path,2049),metadata->'signature' FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND source_revision=$3 AND path ~ `+pinned+` ORDER BY path COLLATE "C" LIMIT $4`,
			i.Tenant, current.Name, current.SourceRevision, maxRubyGemsProxyWithheld+1)
		if err != nil {
			return err
		}
		defer stored.Close()
		for stored.Next() {
			var path string
			var signature []byte
			if err := stored.Scan(&path, &signature); err != nil {
				return err
			}
			if count++; count > maxRubyGemsProxyWithheld {
				return ErrMetadataLimit
			}
			tuple, _, ok := rubygem.ParsePinnedPath(path)
			if !ok || rubyGemsStoredAdmitted(policy, signature) {
				continue
			}
			if withheld[tuple.Name] == nil {
				withheld[tuple.Name] = map[string]bool{}
			}
			withheld[tuple.Name][RubyGemsReleaseKey(tuple)] = true
		}
		return stored.Err()
	})
	if err != nil {
		return nil, err
	}
	return withheld, nil
}

// rubyGemsStoredAdmitted applies a signature policy to a stored gem's
// recorded signature (JSON null or absent when it has none).
func rubyGemsStoredAdmitted(policy *SignaturePolicy, raw []byte) bool {
	var gem RubyGem
	if len(raw) > 0 && string(raw) != "null" {
		gem.Signature = &RubyGemSignature{}
		if json.Unmarshal(raw, gem.Signature) != nil {
			return false
		}
	}
	return RubyGemSignatureAdmitted(policy, gem)
}

func rubyGemsProxyBinding(ctx context.Context, tx pgx.Tx, repo Repository, path, expected string, admissions []NativeAdmission) (rubygem.InfoEntry, error) {
	tuple, digest, valid := rubygem.ParsePinnedPath(path)
	if !valid {
		return rubygem.InfoEntry{}, ErrNotFound
	}
	if err := notDeletedInTx(ctx, tx, repo.Name, path); err != nil {
		return rubygem.InfoEntry{}, err
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`,
		repo.Name, digest).Scan(&denied); err != nil {
		return rubygem.InfoEntry{}, err
	}
	if denied {
		return rubygem.InfoEntry{}, ErrDenied
	}
	catalogPath := RubyGemsProxyCatalogPath(tuple.Name)
	if err := checkHelmProxyGeneration(ctx, tx, repo, catalogPath, admissions); err != nil {
		return rubygem.InfoEntry{}, err
	}
	var current string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.digest,
 CASE WHEN octet_length((a.metadata->$4::text)::text)<=$5 THEN a.metadata->$4::text ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.path=$2 AND a.source_revision=$3 AND a.media_type=$6
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'`,
		repo.Name, catalogPath, repo.SourceRevision, RubyGemsReleaseKey(tuple), rubyGemsMetadataLimit, RubyGemsProxyCatalogMedia).Scan(&current, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return rubygem.InfoEntry{}, ErrSourceChanged
	}
	if err != nil {
		return rubygem.InfoEntry{}, err
	}
	if current != expected {
		return rubygem.InfoEntry{}, ErrSourceChanged
	}
	if len(raw) == 0 {
		return rubygem.InfoEntry{}, ErrNotFound
	}
	var entry rubygem.InfoEntry
	if json.Unmarshal(raw, &entry) != nil || !entry.Valid() || entry.Tuple(tuple.Name) != tuple {
		return rubygem.InfoEntry{}, ErrConflict
	}
	if entry.Checksum != digest {
		return rubygem.InfoEntry{}, ErrNotFound
	}
	return entry, nil
}

// RubyGemsProxyBinding returns the catalog entry a pinned locator names, in
// the catalog generation the caller admitted.
func (s *Store) RubyGemsProxyBinding(ctx context.Context, i Identity, repo Repository, path, expected string, admissions []NativeAdmission) (rubygem.InfoEntry, error) {
	var entry rubygem.InfoEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkRubyGemsProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entry, err = rubyGemsProxyBinding(ctx, tx, current, path, expected, admissions)
		return err
	})
	return entry, err
}

// RubyGemsProxyArtifact reads a cached archive. With an expected catalog
// digest it also proves the archive is still the release that catalog
// advertises.
func (s *Store) RubyGemsProxyArtifact(ctx context.Context, i Identity, repo Repository, path, expected string, admissions []NativeAdmission) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkRubyGemsProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if err := checkHelmProxyGeneration(ctx, tx, current, path, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = rubyGemsMetadataLimit
		a, err = readArtifact(ctx, tx, current.Name, path, current.RequireReview, budget)
		if err != nil {
			return err
		}
		gem, err := validateRubyGemsProxyArchive(a)
		if err != nil || expected == "" {
			return err
		}
		entry, err := rubyGemsProxyBinding(ctx, tx, current, path, expected, admissions)
		if err != nil {
			return err
		}
		if !entry.Binds(gem.Spec, gem.Spec.Name) {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

// RubyGemsProxyVersionsArtifact reads the stored upstream versions index.
func (s *Store) RubyGemsProxyVersionsArtifact(ctx context.Context, i Identity, repo Repository) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkRubyGemsProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		a, err = readArtifact(ctx, tx, current.Name, RubyGemsProxyVersionsPath, false, repositoryReadBudget(current))
		if err != nil {
			return err
		}
		_, err = DecodeRubyGemsProxyVersions(a)
		return err
	})
	return a, err
}

func validateRubyGemsRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	if lease.Path == RubyGemsProxyVersionsPath {
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil {
			return ErrConflict
		}
		a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
		_, err := DecodeRubyGemsProxyVersions(a)
		return err
	}
	if strings.HasPrefix(lease.Path, RubyGemsFormat+"-catalog/info/") {
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Metadata: result.Metadata}
		_, err := DecodeRubyGemsProxyCatalog(a, rubygem.MaxInfoVersions)
		return err
	}
	if result.RubyGemsProxy == nil || !uploadDigest.MatchString(result.RubyGemsProxy.CatalogDigest) {
		return ErrConflict
	}
	entry, err := rubyGemsProxyBinding(ctx, tx, repo, lease.Path, result.RubyGemsProxy.CatalogDigest, result.RubyGemsProxy.Generations)
	if err != nil || result.Status == 304 {
		return err
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	gem, err := validateRubyGemsProxyArchive(a)
	if err != nil || !entry.Binds(gem.Spec, gem.Spec.Name) {
		return ErrConflict
	}
	return nil
}

// ValidateRubyGemsProxyArchive checks a cached archive read from a proxy.
func ValidateRubyGemsProxyArchive(a Artifact) (RubyGem, error) {
	return validateRubyGemsProxyArchive(a)
}
