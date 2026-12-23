// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/composer"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

const ComposerCatalogMedia = "application/vnd.cratectl.composer.catalog+json"

type ComposerProxyCatalog struct {
	Name          string                        `json:"name"`
	Development   bool                          `json:"development"`
	Distributions []composer.RemoteDistribution `json:"distributions"`
}

func ComposerCatalogPath(name string, development bool) string {
	path := "composer-catalog/" + name
	if development {
		path += "~dev"
	}
	return path
}

func ParseComposerCatalogPath(path string) (name string, development, ok bool) {
	name, ok = strings.CutPrefix(path, "composer-catalog/")
	name, development = strings.CutSuffix(name, "~dev")
	return name, development, ok && composer.ValidName(name)
}

func ComposerProxyArchivePath(coordinate composer.Coordinate, digest string) string {
	return "composer-cache/" + digest + "/" + coordinate.Path()
}

func ParseComposerProxyArchive(path string) (composer.Coordinate, string, bool) {
	remaining, prefixed := strings.CutPrefix(path, "composer-cache/")
	digest, relative, found := strings.Cut(remaining, "/")
	coordinate, valid := composer.ParseDistribution(relative)
	return coordinate, digest, prefixed && found && valid && uploadDigest.MatchString(digest)
}

// ComposerProxyPinPath locates a distribution pinned at its first fetch. KEY
// is the SHA-256 of its source URL (ComposerSourceKey), and the cached
// archive records that URL; its digest is whatever the first fetch returned,
// and the path's immutability refuses other bytes thereafter.
func ComposerProxyPinPath(coordinate composer.Coordinate, key string) string {
	return "composer-pin/" + key + "/" + coordinate.Path()
}

func ParseComposerProxyPin(path string) (composer.Coordinate, string, bool) {
	remaining, prefixed := strings.CutPrefix(path, "composer-pin/")
	key, relative, found := strings.Cut(remaining, "/")
	coordinate, valid := composer.ParseDistribution(relative)
	return coordinate, key, prefixed && found && valid && uploadDigest.MatchString(key)
}

// ComposerSourceKey keys a first-fetch pin: the SHA-256 of the source URL.
func ComposerSourceKey(source string) string {
	return crypt.Digest([]byte(source))
}

// ComposerProxyLocator is a distribution's cache path: content-pinned by its
// SHA-256, or pinned at first fetch by its source key.
func ComposerProxyLocator(coordinate composer.Coordinate, key string, firstFetch bool) string {
	if firstFetch {
		return ComposerProxyPinPath(coordinate, key)
	}
	return ComposerProxyArchivePath(coordinate, key)
}

// ParseComposerProxyLocator reads either kind of cache path.
func ParseComposerProxyLocator(path string) (coordinate composer.Coordinate, key string, firstFetch, ok bool) {
	if coordinate, key, ok = ParseComposerProxyArchive(path); ok {
		return coordinate, key, false, true
	}
	coordinate, key, ok = ParseComposerProxyPin(path)
	return coordinate, key, true, ok
}

// ComposerEntryLocator returns where a catalog entry's archive is cached and
// the key its URL carries.
func ComposerEntryLocator(entry composer.RemoteDistribution) (path, key string, firstFetch bool) {
	if entry.ContentPinned() {
		return ComposerProxyArchivePath(entry.Coordinate(), entry.SHA256), entry.SHA256, false
	}
	key = ComposerSourceKey(entry.URL)
	return ComposerProxyPinPath(entry.Coordinate(), key), key, true
}

func decodeComposerCatalog(a Artifact, limit int, byteLimit int64) (ComposerProxyCatalog, error) {
	var catalog ComposerProxyCatalog
	name, development, valid := ParseComposerCatalogPath(a.Path)
	if !valid || a.MediaType != ComposerCatalogMedia || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) == 0 || int64(len(a.Metadata)) > min(byteLimit, composer.CatalogBytes) ||
		json.Unmarshal(a.Metadata, &catalog) != nil || catalog.Name != name || catalog.Development != development ||
		catalog.Distributions == nil || len(catalog.Distributions) > min(limit, 10000) {
		return ComposerProxyCatalog{}, ErrConflict
	}
	versions := make(map[string]bool, len(catalog.Distributions))
	for _, entry := range catalog.Distributions {
		coordinate := entry.Coordinate()
		if coordinate.Name != name || coordinate.Development() != development || !entry.ValidFor(coordinate) || versions[coordinate.Version] {
			return ComposerProxyCatalog{}, ErrConflict
		}
		versions[coordinate.Version] = true
	}
	return catalog, nil
}

func composerReadCatalog(ctx context.Context, tx pgx.Tx, r Repository, name string, development bool, limit int, byteLimit int64,
	admissions []NativeAdmission) (Artifact, ComposerProxyCatalog, error) {
	path := ComposerCatalogPath(name, development)
	state, err := nativeCatalogRetrieval(ctx, tx, r.Name, path)
	if err != nil {
		return Artifact{}, ComposerProxyCatalog{}, err
	}
	if state.State != "ready" || state.SourceRevision != r.SourceRevision || (!state.Fresh() && !nativeGenerationAdmitted(state, admissions, false)) {
		return Artifact{}, ComposerProxyCatalog{}, ErrSourceChanged
	}
	budget := repositoryReadBudget(r)
	budget.sqlMetadataBytes = min(byteLimit, composer.CatalogBytes)
	a, err := readArtifact(ctx, tx, r.Name, path, false, budget)
	if err != nil {
		return a, ComposerProxyCatalog{}, err
	}
	catalog, err := decodeComposerCatalog(a, limit, byteLimit)
	return a, catalog, err
}

// ComposerProxyVersions filters one admitted catalog using current package
// decisions and retained lifecycle. Its URLs pin exact SHA-256, or, when the
// proxy allows first-fetch pins, the source key of a distribution whose
// upstream pins none; such a version's decisions apply to the bytes its first
// fetch cached.
//
// With review set only allowed cached versions are listed whatever the
// proxy's own policy, as a reviewed group reading a proxy member does.
func (s *Store) ComposerProxyVersions(ctx context.Context, i Identity, repo Repository, a Artifact,
	limit int, byteLimit int64, admissions []NativeAdmission, review bool) ([]composer.RemoteDistribution, error) {
	var out []composer.RemoteDistribution
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
		if err != nil {
			return err
		}
		if r.Format != "composer" || r.Mode != "proxy" || r.SourceRevision != repo.SourceRevision {
			return ErrSourceChanged
		}
		name, development, ok := ParseComposerCatalogPath(a.Path)
		if !ok {
			return ErrConflict
		}
		current, catalog, err := composerReadCatalog(ctx, tx, r, name, development, limit, byteLimit, admissions)
		if err != nil {
			return err
		}
		if current.Digest != a.Digest {
			return ErrSourceChanged
		}
		candidates := make([]composer.RemoteDistribution, 0, len(catalog.Distributions))
		paths := make([]string, 0, len(catalog.Distributions))
		digests := make([]string, 0, len(catalog.Distributions))
		installations := make([]string, 0, len(catalog.Distributions))
		for _, entry := range catalog.Distributions {
			if !entry.ContentPinned() && !r.Settings.ComposerFirstFetchPins {
				continue
			}
			path, _, _ := ComposerEntryLocator(entry)
			candidates = append(candidates, entry)
			paths = append(paths, path)
			digests = append(digests, entry.SHA256)
			installation := entry.Package
			installation.Description = ""
			data, err := json.Marshal(installation)
			if err != nil {
				return err
			}
			installations = append(installations, string(data))
		}
		rows, err := tx.Query(ctx, `SELECT requested.position
FROM unnest($1::text[],$2::text[],$3::text[]) WITH ORDINALITY AS requested(path,digest,installation,position)
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($4,$5,requested.path,$6)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($4,$5,COALESCE(NULLIF(requested.digest,''),a.digest))
LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($4,$5,requested.path)
LEFT JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($4,$5,requested.path,$6)
WHERE NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cached.state IN ('negative','failed'),false)
 AND (a.path IS NULL OR ((a.metadata->'package')-'description')=requested.installation::jsonb)
 AND (NOT $7::boolean OR (COALESCE(d.decision,a.decision)='allowed' AND a.digest=COALESCE(NULLIF(requested.digest,''),a.digest) AND
      a.metadata->>'archive_validated'='true' AND cached.state='ready' AND cached.fresh_until>clock_timestamp()))
ORDER BY requested.position`, paths, digests, installations, i.Tenant, r.Name, r.SourceRevision, r.RequireReview || review)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var position int
			if err := rows.Scan(&position); err != nil {
				return err
			}
			if position < 1 || position > len(candidates) {
				return ErrConflict
			}
			out = append(out, candidates[position-1])
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out) == 0 {
			return ErrNotFound
		}
		return nil
	})
	return out, err
}

// composerProxyBinding finds the admitted catalog's entry for a locator: one
// pinning exactly digest, or, for a first-fetch pin, one pinning no SHA-256
// whose source URL has that key while the proxy allows such pins.
func composerProxyBinding(ctx context.Context, tx pgx.Tx, r Repository, coordinate composer.Coordinate, digest string, firstFetch bool, catalogDigest string,
	limit int, byteLimit int64, admissions []NativeAdmission) (composer.RemoteDistribution, error) {
	a, catalog, err := composerReadCatalog(ctx, tx, r, coordinate.Name, coordinate.Development(), limit, byteLimit, admissions)
	if err != nil {
		return composer.RemoteDistribution{}, err
	}
	if catalogDigest != "" && a.Digest != catalogDigest {
		return composer.RemoteDistribution{}, ErrSourceChanged
	}
	for _, entry := range catalog.Distributions {
		if entry.Coordinate() == coordinate {
			if firstFetch && (entry.ContentPinned() || !r.Settings.ComposerFirstFetchPins || ComposerSourceKey(entry.URL) != digest) ||
				!firstFetch && entry.SHA256 != digest {
				return composer.RemoteDistribution{}, ErrConflict
			}
			return entry, nil
		}
	}
	return composer.RemoteDistribution{}, ErrNotFound
}

// ComposerProxyBinding checks a locator (ComposerProxyLocator) against current
// lifecycle and decisions and returns the admitted catalog's entry for it. A
// first-fetch pin's decisions apply to the bytes it cached, once it has.
func (s *Store) ComposerProxyBinding(ctx context.Context, i Identity, repo Repository, coordinate composer.Coordinate, digest string, firstFetch bool,
	catalogDigest string, limit int, byteLimit int64, admissions []NativeAdmission) (composer.RemoteDistribution, error) {
	var entry composer.RemoteDistribution
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
		if err != nil {
			return err
		}
		if r.Format != "composer" || r.Mode != "proxy" || r.SourceRevision != repo.SourceRevision {
			return ErrSourceChanged
		}
		path := ComposerProxyLocator(coordinate, digest, firstFetch)
		if err := notDeletedInTx(ctx, tx, repo.Name, path); err != nil {
			return err
		}
		decision := ""
		query, subject := `SELECT COALESCE((SELECT decision FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2),'')`, digest
		if firstFetch {
			query, subject = `SELECT COALESCE((SELECT d.decision FROM cratectl.artifacts a
JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=(a.tenant,a.repository,a.digest)
WHERE a.repository=$1 AND a.path=$2),'')`, path
		}
		if err := tx.QueryRow(ctx, query, repo.Name, subject).Scan(&decision); err != nil {
			return err
		}
		if decision == "denied" {
			return ErrContentDenied
		}
		entry, err = composerProxyBinding(ctx, tx, r, coordinate, digest, firstFetch, catalogDigest, limit, byteLimit, admissions)
		return err
	})
	return entry, err
}

func (s *Store) ComposerProxyArtifact(ctx context.Context, i Identity, repo Repository, path, catalogDigest string, limit int, byteLimit int64,
	admissions []NativeAdmission) (Artifact, error) {
	var artifact Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
		if err != nil {
			return err
		}
		if r.Format != "composer" || r.Mode != "proxy" || r.SourceRevision != repo.SourceRevision {
			return ErrSourceChanged
		}
		coordinate, digest, firstFetch, valid := ParseComposerProxyLocator(path)
		if !valid {
			return ErrConflict
		}
		state, err := nativeCatalogRetrieval(ctx, tx, r.Name, path)
		if err != nil {
			return err
		}
		if state.State != "ready" || state.SourceRevision != r.SourceRevision || (!state.Fresh() && !nativeGenerationAdmitted(state, admissions, false)) {
			return ErrSourceChanged
		}
		budget := repositoryReadBudget(r)
		budget.sqlMetadataBytes = composerMetadataBytes
		artifact, err = readArtifact(ctx, tx, r.Name, path, r.RequireReview, budget)
		if err != nil {
			return err
		}
		current, err := decodeComposerPackage(artifact)
		if err != nil {
			return err
		}
		if catalogDigest != "" {
			entry, err := composerProxyBinding(ctx, tx, r, coordinate, digest, firstFetch, catalogDigest, limit, byteLimit, admissions)
			if err != nil {
				return err
			}
			if !composerArchiveMatches(entry, current, firstFetch) {
				return ErrConflict
			}
		}
		return nil
	})
	return artifact, err
}

func composerArchiveMatches(entry composer.RemoteDistribution, current ComposerPackage, firstFetch bool) bool {
	return (entry.SHA1 == "" || entry.SHA1 == current.SHA1) && entry.Package.SameInstallation(current.Package) && (!firstFetch || current.SourceURL == entry.URL)
}

// checkComposerPin refuses a refill of a first-fetch pin whose bytes differ
// from the archive its first fill cached.
func checkComposerPin(ctx context.Context, tx pgx.Tx, lease Retrieval, result RetrievalResult) error {
	if result.Object == nil || result.Status != 200 || result.Failure != "" {
		return nil
	}
	if _, _, firstFetch, ok := ParseComposerProxyLocator(lease.Path); !ok || !firstFetch {
		return nil
	}
	var digest string
	err := tx.QueryRow(ctx, `SELECT digest FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, lease.Repository, lease.Path).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if digest != result.Object.Digest {
		return ErrConflict
	}
	return nil
}

func validateComposerRetrieval(lease Retrieval, result RetrievalResult) error {
	if result.Object == nil || result.Status != 200 || result.Failure != "" {
		return nil
	}
	a := Artifact{Path: lease.Path, Digest: result.Object.Digest, Size: result.Object.Size, MediaType: result.MediaType, Metadata: result.Metadata}
	if _, _, ok := ParseComposerCatalogPath(lease.Path); ok {
		if a.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != a.Digest {
			return ErrConflict
		}
		_, err := decodeComposerCatalog(a, 10000, composer.CatalogBytes)
		return err
	}
	if _, _, _, ok := ParseComposerProxyLocator(lease.Path); !ok {
		return ErrConflict
	}
	_, err := decodeComposerPackage(a)
	return err
}
