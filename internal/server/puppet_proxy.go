// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/puppetmod"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
)

type puppetProxyContextKey struct{}

var puppetSHA = regexp.MustCompile(`^[a-f0-9]{64}$`)
var puppetMD5Hex = regexp.MustCompile(`^[a-f0-9]{32}$`)

const puppetProxyPages = 50

// puppetProxy serves a read-only Forge proxy (ADR 0117) from an admitted
// release catalog and digest-pinned archives.
func (s *Server) puppetProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Puppet proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if p == "v3/releases" {
		owner, name, ok := puppetmod.ParseFullName(r.URL.Query().Get("module"))
		if !ok {
			fail(w, 400, "invalid_module", "Name a module as OWNER-NAME.")
			return
		}
		releases, _, err := s.puppetProxyCatalog(ctx, i, repo, owner, name, force)
		if err == nil && len(releases) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		results := make([]map[string]any, 0, len(releases))
		for _, release := range releases {
			c := puppetmod.Coordinate{Owner: owner, Name: name, Version: release.Version}
			results = append(results, map[string]any{"slug": c.Full() + "-" + c.Version, "version": c.Version, "metadata": release.Metadata,
				"file_uri": "/" + store.PuppetProxyFilePath(c, release.SHA256), "file_sha256": release.SHA256, "file_md5": release.MD5,
				"module": map[string]any{"slug": c.Full(), "name": name, "owner": map[string]string{"slug": owner, "username": owner}}})
		}
		writeJSON(w, http.StatusOK, map[string]any{"pagination": map[string]any{"limit": len(results), "offset": 0, "total": len(results), "next": nil, "previous": nil}, "results": results})
		return
	}
	c, digest, ok := store.ParsePuppetProxyFilePath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	releases, catalog, err := s.puppetProxyCatalog(ctx, i, repo, c.Owner, c.Name, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	index := slices.IndexFunc(releases, func(release store.PuppetProxyRelease) bool {
		return release.Version == c.Version && release.SHA256 == digest
	})
	if index < 0 {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, puppetProxyContextKey{}, &releases[index]), i, repo, p, force)
	if err == nil && resolved.artifact.Digest != digest {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved.admissions = append(resolved.admissions, catalog.admissions...)
	// Through a group, the group's review and revision are checked again
	// when the release is served.
	if group, ok := ctx.Value(puppetGroupKey{}).(store.Repository); ok {
		resolved.groups, resolved.groupRevisions = []string{group.Name}, map[string]int64{group.Name: group.SourceRevision}
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// puppetProxyCatalog admits and reads a module's release catalog, oldest
// release first.
func (s *Server) puppetProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, owner, name string, force bool) ([]store.PuppetProxyRelease, resolvedArtifact, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, store.PuppetProxyCatalogPath(owner, name), force)
	if err != nil {
		return nil, resolved, err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
	if err != nil {
		return nil, resolved, err
	}
	defer file.Close()
	var releases []store.PuppetProxyRelease
	data, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil || len(data) > 16<<20 || json.Unmarshal(data, &releases) != nil {
		return nil, resolved, store.ErrConflict
	}
	return releases, resolved, nil
}

func (s *Server) fillPuppetProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	result := s.fetchPuppetProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

// puppetRetrievalStatus classifies an upstream status that is not 200.
func puppetRetrievalStatus(response *http.Response, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	result := store.RetrievalResult{Status: response.StatusCode}
	switch {
	case response.StatusCode == http.StatusNotFound:
		repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, response.StatusCode)
	case response.StatusCode >= 500:
		result.Failure = "transient_upstream_failure"
	default:
		result.Failure = "upstream_rejected_request"
	}
	return result
}

func (s *Server) fetchPuppetProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	config := *repo.Settings.Upstream
	release, _ := ctx.Value(puppetProxyContextKey{}).(*store.PuppetProxyRelease)
	c, digest, archive := store.ParsePuppetProxyFilePath(lease.Path)
	if archive {
		if release == nil || release.SHA256 != digest || release.Version != c.Version {
			return store.RetrievalResult{Failure: "upstream_puppet_binding_changed"}
		}
		var err error
		if config, err = downloadSource(repo, release.URL); err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
	}
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	if archive {
		return s.fetchPuppetProxyArchive(ctx, i, repo, lease, endpoint, c, *release)
	}
	module, _ := strings.CutPrefix(lease.Path, "puppet-proxy/releases/")
	owner, name, ok := puppetmod.ParseFullName(module)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	releases := []store.PuppetProxyRelease{}
	seen := map[string]bool{}
	var first *http.Response
	pageSize := s.PuppetProxyPageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	offset := 0
	for page := 0; ; page++ {
		if page == puppetProxyPages {
			return store.RetrievalResult{Failure: "upstream_metadata_budget"}
		}
		// The proxy chooses each page's limit and offset and never follows
		// the source's own pagination links. Release documents it does not
		// keep (readme, changelog, license, reference) are excluded: on the
		// public Forge they are most of each page.
		response, err := endpoint.GetQuery(ctx, "v3/releases", url.Values{"module": {owner + "-" + name}, "limit": {strconv.Itoa(pageSize)},
			"offset": {strconv.Itoa(offset)}, "exclude_fields": {"readme changelog license reference"}})
		if err != nil {
			return store.RetrievalResult{Failure: cargoTransportFailure(err)}
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return puppetRetrievalStatus(response, repo, lease)
		}
		if first == nil {
			first = response
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 16<<20+1))
		response.Body.Close()
		var listing struct {
			Pagination struct {
				Next *string `json:"next"`
			} `json:"pagination"`
			Results []struct {
				Version  string          `json:"version"`
				Metadata json.RawMessage `json:"metadata"`
				FileURI  string          `json:"file_uri"`
				SHA256   string          `json:"file_sha256"`
				MD5      string          `json:"file_md5"`
			} `json:"results"`
		}
		if err != nil || len(data) > 16<<20 || json.Unmarshal(data, &listing) != nil {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		for _, item := range listing.Results {
			c := puppetmod.Coordinate{Owner: owner, Name: name, Version: item.Version}
			target := item.FileURI
			if strings.HasPrefix(target, "/") {
				target = strings.TrimSuffix(config.URL, "/") + target
			}
			if _, err := puppetmod.Check(item.Metadata, c); err != nil || !puppetSHA.MatchString(item.SHA256) || seen[c.Version] ||
				item.MD5 != "" && !puppetMD5Hex.MatchString(item.MD5) || len(target) > 2048 {
				continue
			}
			// Releases hosted outside the source and its download sources are
			// never advertised, so no credential leaves them.
			if _, err := downloadSource(repo, target); err != nil {
				continue
			}
			seen[c.Version] = true
			releases = append(releases, store.PuppetProxyRelease{Version: c.Version, Metadata: item.Metadata, URL: target, SHA256: item.SHA256, MD5: item.MD5})
			if len(releases) > s.NativeVersionLimit {
				return store.RetrievalResult{Failure: "upstream_metadata_budget"}
			}
		}
		if listing.Pagination.Next == nil || *listing.Pagination.Next == "" || len(listing.Results) == 0 {
			break
		}
		offset += len(listing.Results)
	}
	slices.SortFunc(releases, func(a, b store.PuppetProxyRelease) int {
		left, _ := semver.StrictNewVersion(a.Version)
		right, _ := semver.StrictNewVersion(b.Version)
		return left.Compare(right)
	})
	body, err := json.Marshal(releases)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result := store.RetrievalResult{Status: http.StatusOK}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(first.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	result.StaleSeconds = repo.Settings.Cache.StaleSeconds
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(body), "", int64(len(body)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Object, result.MediaType = &object, store.PuppetProxyCatalogMedia
	return result
}

// fetchPuppetProxyArchive stores an archive under its admitted SHA-256 and
// checks that its metadata.json is the release the catalog admitted.
func (s *Server) fetchPuppetProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint,
	c puppetmod.Coordinate, release store.PuppetProxyRelease) store.RetrievalResult {
	response, err := endpoint.GetURL(ctx, release.URL, nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: http.StatusOK}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, puppetmod.MaxArchiveBytes+1), release.SHA256, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil || object.Size > puppetmod.MaxArchiveBytes {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	document, err := puppetmod.Inspect(ctx, file, c)
	file.Close()
	if err != nil {
		result.Failure = "upstream_archive_invalid"
		return result
	}
	inspected, _ := puppetmod.Check(document, c)
	admitted, _ := puppetmod.Check(release.Metadata, c)
	left, _ := json.Marshal(inspected.Dependencies)
	right, _ := json.Marshal(admitted.Dependencies)
	if !bytes.Equal(left, right) {
		result.Failure = "upstream_puppet_binding_changed"
		return result
	}
	result.Object, result.MediaType = &object, store.PuppetArchiveMedia
	return result
}
