// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/url"
	"slices"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"github.com/jackc/pgx/v5"
)

// An Ansible proxy keeps, per collection, the admitted version list at
// ansible-catalog/NS/NAME and, per version a client asked for, the admitted
// detail at ansible-version/NS/NAME/VERSION: the artifact SHA-256, size,
// download URL and dependencies the source advertised. Artifacts are cached
// at pinned locators sha256/DIGEST/NS-NAME-VERSION.tar.gz (ADR 0095).
const (
	AnsibleProxyCatalogMedia = "application/vnd.cratectl.ansible.catalog+json"
	AnsibleProxyVersionMedia = "application/vnd.cratectl.ansible.version+json"
	ansibleProxyCatalogLimit = 1 << 20
	ansibleProxyVersionLimit = 32 << 10
)

func AnsibleProxyCatalogPath(namespace, name string) string {
	return AnsibleFormat + "-catalog/" + namespace + "/" + name
}

func AnsibleProxyVersionPath(namespace, name, version string) string {
	return AnsibleFormat + "-version/" + namespace + "/" + name + "/" + version
}

// ParseAnsibleProxyCatalogPath reverses AnsibleProxyCatalogPath.
func ParseAnsibleProxyCatalogPath(p string) (namespace, name string, ok bool) {
	rest, found := strings.CutPrefix(p, AnsibleFormat+"-catalog/")
	namespace, name, cut := strings.Cut(rest, "/")
	if !found || !cut || !galaxy.ValidName(namespace) || !galaxy.ValidName(name) {
		return "", "", false
	}
	return namespace, name, true
}

// ParseAnsibleProxyVersionPath reverses AnsibleProxyVersionPath.
func ParseAnsibleProxyVersionPath(p string) (namespace, name, version string, ok bool) {
	rest, found := strings.CutPrefix(p, AnsibleFormat+"-version/")
	parts := strings.Split(rest, "/")
	if !found || len(parts) != 3 || !galaxy.ValidName(parts[0]) || !galaxy.ValidName(parts[1]) || !galaxy.ValidVersion(parts[2]) {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// AnsibleProxyCatalog is the stored version list of one collection.
type AnsibleProxyCatalog struct {
	Versions []string `json:"versions"`
}

// AnsibleProxyAdmission is the catalog, and for an artifact the version
// detail, a request was admitted against.
type AnsibleProxyAdmission struct {
	CatalogDigest string
	DetailDigest  string
	Generations   []NativeAdmission
}

// AnsibleProxyListed is one consumable version and, once its detail is
// admitted, the digest it advertised.
type AnsibleProxyListed struct {
	Version string
	Digest  string
}

// DecodeAnsibleProxyCatalog checks a stored catalog: canonical, unique and
// sorted versions within the limit.
func DecodeAnsibleProxyCatalog(a Artifact, limit int) ([]string, error) {
	var c AnsibleProxyCatalog
	_, _, ok := ParseAnsibleProxyCatalogPath(a.Path)
	if !ok || a.MediaType != AnsibleProxyCatalogMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) == 0 ||
		len(a.Metadata) > ansibleProxyCatalogLimit || json.Unmarshal(a.Metadata, &c) != nil || c.Versions == nil ||
		len(c.Versions) > min(limit, galaxy.MaxListingVersions) || !slices.IsSorted(c.Versions) {
		return nil, ErrConflict
	}
	for n, version := range c.Versions {
		if !galaxy.ValidVersion(version) || n > 0 && c.Versions[n-1] == version {
			return nil, ErrConflict
		}
	}
	return c.Versions, nil
}

// DecodeAnsibleProxyVersion checks a stored version detail. Its download URL
// was resolved against the source and admitted inside it when it was fetched.
func DecodeAnsibleProxyVersion(a Artifact) (galaxy.VersionDetail, error) {
	var d galaxy.VersionDetail
	namespace, name, version, ok := ParseAnsibleProxyVersionPath(a.Path)
	if !ok || a.MediaType != AnsibleProxyVersionMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) == 0 ||
		len(a.Metadata) > ansibleProxyVersionLimit || json.Unmarshal(a.Metadata, &d) != nil || !d.Valid(namespace, name, version) {
		return galaxy.VersionDetail{}, ErrConflict
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return galaxy.VersionDetail{}, ErrConflict
	}
	return d, nil
}

// validateAnsibleProxyArchive checks a cached artifact as a hosted one would
// be, at its pinned locator and digest.
func validateAnsibleProxyArchive(a Artifact) (AnsibleCollection, error) {
	namespace, name, version, digest, ok := galaxy.ParsePinnedPath(a.Path)
	if !ok || a.Digest != digest {
		return AnsibleCollection{}, ErrConflict
	}
	a.Path = galaxy.ArtifactPath(namespace, name, version)
	return ValidateAnsibleArtifact(a)
}

func checkAnsibleProxySource(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != AnsibleFormat || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func ansibleProxyCatalog(ctx context.Context, tx pgx.Tx, repo Repository, namespace, name, expected string, limit int, admissions []NativeAdmission) ([]string, error) {
	path := AnsibleProxyCatalogPath(namespace, name)
	if err := checkHelmProxyGeneration(ctx, tx, repo, path, admissions); err != nil {
		return nil, err
	}
	budget := repositoryReadBudget(repo)
	budget.sqlMetadataBytes = ansibleProxyCatalogLimit
	a, err := readArtifact(ctx, tx, repo.Name, path, false, budget)
	if err != nil {
		return nil, err
	}
	if a.Digest != expected {
		return nil, ErrSourceChanged
	}
	return DecodeAnsibleProxyCatalog(a, limit)
}

// ansibleProxyDetail returns the detail of a version the admitted catalog
// lists, at the detail generation and digest the caller admitted.
func ansibleProxyDetail(ctx context.Context, tx pgx.Tx, repo Repository, namespace, name, version string, plan AnsibleProxyAdmission) (galaxy.VersionDetail, error) {
	versions, err := ansibleProxyCatalog(ctx, tx, repo, namespace, name, plan.CatalogDigest, galaxy.MaxListingVersions, plan.Generations)
	if err != nil {
		return galaxy.VersionDetail{}, err
	}
	if _, found := slices.BinarySearch(versions, version); !found {
		return galaxy.VersionDetail{}, ErrNotFound
	}
	path := AnsibleProxyVersionPath(namespace, name, version)
	if err := checkHelmProxyGeneration(ctx, tx, repo, path, plan.Generations); err != nil {
		return galaxy.VersionDetail{}, err
	}
	budget := repositoryReadBudget(repo)
	budget.sqlMetadataBytes = ansibleProxyVersionLimit
	a, err := readArtifact(ctx, tx, repo.Name, path, false, budget)
	if errors.Is(err, ErrNotFound) {
		return galaxy.VersionDetail{}, ErrSourceChanged
	}
	if err != nil {
		return galaxy.VersionDetail{}, err
	}
	if a.Digest != plan.DetailDigest {
		return galaxy.VersionDetail{}, ErrSourceChanged
	}
	return DecodeAnsibleProxyVersion(a)
}

// ansibleProxyVisible applies current digest decisions, lifecycle, failed
// detail and artifact fills and review to versions of one collection. A version whose detail has
// not been admitted has no known digest yet: it is listed unless review is
// required or its detail fill failed, and its detail and artifact are checked
// when a client asks.
func ansibleProxyVisible(ctx context.Context, tx pgx.Tx, i Identity, repo Repository, namespace, name string, versions []string) ([]AnsibleProxyListed, error) {
	details, files := make([]string, 0, len(versions)), make([]string, 0, len(versions))
	for _, version := range versions {
		details = append(details, AnsibleProxyVersionPath(namespace, name, version))
		files = append(files, galaxy.FileName(namespace, name, version))
	}
	rows, err := tx.Query(ctx, `SELECT requested.position, COALESCE(detail.digest,'')
FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS requested(detail_path,file,position)
LEFT JOIN LATERAL (SELECT left(v.metadata->>'digest',65) AS digest FROM cratectl.artifacts v
 WHERE (v.tenant,v.repository,v.path,v.source_revision)=($3,$4,requested.detail_path,$5) AND v.media_type=$7) detail ON true
LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($3,$4,'sha256/'||detail.digest||'/'||requested.file,$5)
LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($3,$4,detail.digest)
LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($3,$4,'sha256/'||detail.digest||'/'||requested.file)
LEFT JOIN cratectl.retrievals cached ON (cached.tenant,cached.repository,cached.path,cached.source_revision)=($3,$4,'sha256/'||detail.digest||'/'||requested.file,$5)
LEFT JOIN cratectl.retrievals fetched ON (fetched.tenant,fetched.repository,fetched.path,fetched.source_revision)=($3,$4,requested.detail_path,$5)
WHERE NOT (detail.digest IS NULL AND COALESCE(fetched.state IN ('negative','failed') AND fetched.fresh_until>clock_timestamp(),false))
 AND ((detail.digest IS NULL AND NOT $6::boolean) OR (detail.digest IS NOT NULL
 AND NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cached.state IN ('negative','failed') AND cached.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=detail.digest AND a.metadata->>'validated'='true'))
 AND (NOT $6::boolean OR (COALESCE(d.decision,a.decision)='allowed' AND a.path IS NOT NULL AND cached.state='ready'))))
ORDER BY requested.position`, details, files, i.Tenant, repo.Name, repo.SourceRevision, repo.RequireReview, AnsibleProxyVersionMedia)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var listed []AnsibleProxyListed
	for rows.Next() {
		var position int
		var digest string
		if err := rows.Scan(&position, &digest); err != nil {
			return nil, err
		}
		if position < 1 || position > len(versions) || digest != "" && !uploadDigest.MatchString(digest) {
			return nil, ErrConflict
		}
		listed = append(listed, AnsibleProxyListed{Version: versions[position-1], Digest: digest})
	}
	return listed, rows.Err()
}

// AnsibleProxyVersions lists the consumable versions of one collection from
// the catalog the caller admitted.
func (s *Store) AnsibleProxyVersions(ctx context.Context, i Identity, repo Repository, namespace, name, expected string, limit int, admissions []NativeAdmission) ([]AnsibleProxyListed, error) {
	var listed []AnsibleProxyListed
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkAnsibleProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		// A group passes its proxy member with the group's review as well.
		current.RequireReview = current.RequireReview || repo.RequireReview
		versions, err := ansibleProxyCatalog(ctx, tx, current, namespace, name, expected, limit, admissions)
		if err != nil {
			return err
		}
		listed, err = ansibleProxyVisible(ctx, tx, i, current, namespace, name, versions)
		return err
	})
	return listed, err
}

// AnsibleProxyVersion returns an admitted version detail a client may use. A
// denied digest answers denied; a version hidden by lifecycle, a failed fill
// or review is not found.
func (s *Store) AnsibleProxyVersion(ctx context.Context, i Identity, repo Repository, namespace, name, version string, plan AnsibleProxyAdmission) (galaxy.VersionDetail, error) {
	var detail galaxy.VersionDetail
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkAnsibleProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		// A group passes its proxy member with the group's review as well.
		current.RequireReview = current.RequireReview || repo.RequireReview
		if detail, err = ansibleProxyDetail(ctx, tx, current, namespace, name, version, plan); err != nil {
			return err
		}
		if err := ansibleProxyDenied(ctx, tx, current, detail.Digest); err != nil {
			return err
		}
		listed, err := ansibleProxyVisible(ctx, tx, i, current, namespace, name, []string{version})
		if err != nil {
			return err
		}
		if len(listed) != 1 || listed[0].Digest != detail.Digest {
			return ErrNotFound
		}
		return nil
	})
	return detail, err
}

func ansibleProxyDenied(ctx context.Context, tx pgx.Tx, repo Repository, digest string) error {
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`,
		repo.Name, digest).Scan(&denied); err != nil {
		return err
	}
	if denied {
		return ErrDenied
	}
	return nil
}

func ansibleProxyBinding(ctx context.Context, tx pgx.Tx, repo Repository, path string, plan AnsibleProxyAdmission) (galaxy.VersionDetail, error) {
	namespace, name, version, digest, valid := galaxy.ParsePinnedPath(path)
	if !valid {
		return galaxy.VersionDetail{}, ErrNotFound
	}
	if err := notDeletedInTx(ctx, tx, repo.Name, path); err != nil {
		return galaxy.VersionDetail{}, err
	}
	if err := ansibleProxyDenied(ctx, tx, repo, digest); err != nil {
		return galaxy.VersionDetail{}, err
	}
	detail, err := ansibleProxyDetail(ctx, tx, repo, namespace, name, version, plan)
	if err != nil {
		return galaxy.VersionDetail{}, err
	}
	if detail.Digest != digest {
		return galaxy.VersionDetail{}, ErrNotFound
	}
	return detail, nil
}

// AnsibleProxyBinding returns the version detail a pinned locator names, in
// the catalog and detail generations the caller admitted.
func (s *Store) AnsibleProxyBinding(ctx context.Context, i Identity, repo Repository, path string, plan AnsibleProxyAdmission) (galaxy.VersionDetail, error) {
	var detail galaxy.VersionDetail
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkAnsibleProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		detail, err = ansibleProxyBinding(ctx, tx, current, path, plan)
		return err
	})
	return detail, err
}

// AnsibleProxyVersionArtifact reads a stored version detail for the proxy
// cache path.
func (s *Store) AnsibleProxyVersionArtifact(ctx context.Context, i Identity, repo Repository, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkAnsibleProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = ansibleProxyVersionLimit
		if a, err = readArtifact(ctx, tx, current.Name, path, false, budget); err != nil {
			return err
		}
		_, err = DecodeAnsibleProxyVersion(a)
		return err
	})
	return a, err
}

// AnsibleProxyArtifact reads a cached artifact. With an admission it also
// proves the artifact is still the version that detail advertises.
func (s *Store) AnsibleProxyArtifact(ctx context.Context, i Identity, repo Repository, path string, plan *AnsibleProxyAdmission, admissions []NativeAdmission) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkAnsibleProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		// A group passes its proxy member with the group's review as well.
		current.RequireReview = current.RequireReview || repo.RequireReview
		if err := checkHelmProxyGeneration(ctx, tx, current, path, admissions); err != nil {
			return err
		}
		budget := repositoryReadBudget(current)
		budget.sqlMetadataBytes = ansibleMetadataLimit
		if a, err = readArtifact(ctx, tx, current.Name, path, current.RequireReview, budget); err != nil {
			return err
		}
		c, err := validateAnsibleProxyArchive(a)
		if err != nil || plan == nil {
			return err
		}
		detail, err := ansibleProxyBinding(ctx, tx, current, path, *plan)
		if err != nil {
			return err
		}
		if !detail.Binds(c.Collection) {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

func validateAnsibleRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	metadata := func() error {
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		return nil
	}
	if _, _, ok := ParseAnsibleProxyCatalogPath(lease.Path); ok {
		if result.Status == 304 {
			return nil
		}
		if err := metadata(); err != nil {
			return err
		}
		_, err := DecodeAnsibleProxyCatalog(Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Metadata: result.Metadata}, galaxy.MaxListingVersions)
		return err
	}
	if result.AnsibleProxy == nil || !uploadDigest.MatchString(result.AnsibleProxy.CatalogDigest) {
		return ErrConflict
	}
	plan := *result.AnsibleProxy
	if namespace, name, version, ok := ParseAnsibleProxyVersionPath(lease.Path); ok {
		versions, err := ansibleProxyCatalog(ctx, tx, repo, namespace, name, plan.CatalogDigest, galaxy.MaxListingVersions, plan.Generations)
		if err != nil {
			return err
		}
		if _, found := slices.BinarySearch(versions, version); !found {
			return ErrNotFound
		}
		if result.Status == 304 {
			return nil
		}
		if err := metadata(); err != nil {
			return err
		}
		_, err = DecodeAnsibleProxyVersion(Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Metadata: result.Metadata})
		return err
	}
	detail, err := ansibleProxyBinding(ctx, tx, repo, lease.Path, plan)
	if err != nil || result.Status == 304 {
		return err
	}
	if result.Object == nil {
		return ErrConflict
	}
	c, err := validateAnsibleProxyArchive(Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata})
	if err != nil || !detail.Binds(c.Collection) {
		return ErrConflict
	}
	return nil
}

// AnsibleProxyCatalogLists reports whether the admitted catalog lists a
// version, before its detail may be fetched from the source.
func (s *Store) AnsibleProxyCatalogLists(ctx context.Context, i Identity, repo Repository, namespace, name, version string, plan AnsibleProxyAdmission) error {
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, err := checkAnsibleProxySource(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		versions, err := ansibleProxyCatalog(ctx, tx, current, namespace, name, plan.CatalogDigest, galaxy.MaxListingVersions, plan.Generations)
		if err != nil {
			return err
		}
		if _, found := slices.BinarySearch(versions, version); !found {
			return ErrNotFound
		}
		return nil
	})
}
