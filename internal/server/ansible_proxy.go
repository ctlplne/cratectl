// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
)

type ansibleProxyContextKey struct{}

// ansibleProxyEpoch stands for times a proxy does not keep: clients compare
// the collection's updated_at marker, which names the catalog and versions.
const ansibleProxyEpoch = "1970-01-01T00:00:00.000000Z"

// ansibleProxy serves a read-only Galaxy v3 proxy (ADR 0095): version lists
// come from the admitted upstream catalog, version details from admitted
// upstream details, and every download URL is a digest-pinned locator here.
func (s *Server) ansibleProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "An Ansible proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	parts := strings.Split(p, "/")
	switch {
	case p == "" || p == "api":
		writeJSON(w, http.StatusOK, map[string]any{"available_versions": map[string]string{"v3": "v3/"}, "current_version": "v3",
			"description": "cratectl Ansible collection proxy"})
	case len(parts) >= 4 && len(parts) <= 6 && parts[0] == "v3" && parts[1] == "collections":
		namespace, name := parts[2], parts[3]
		if !galaxy.ValidName(namespace) || !galaxy.ValidName(name) || len(parts) >= 5 && parts[4] != "versions" ||
			len(parts) == 6 && !galaxy.ValidVersion(parts[5]) {
			respondErr(w, store.ErrNotFound)
			return
		}
		catalog, err := s.resolveProxy(ctx, i, repo, store.AnsibleProxyCatalogPath(namespace, name), force)
		if err != nil {
			respondErr(w, err)
			return
		}
		plan := store.AnsibleProxyAdmission{CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}
		if len(parts) == 6 {
			detail, _, err := s.ansibleProxyDetail(ctx, i, repo, namespace, name, parts[5], plan, force)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.writeAnsibleProxyVersion(w, base, detail)
			return
		}
		listed, err := s.DB.AnsibleProxyVersions(ctx, i, repo, namespace, name, plan.CatalogDigest, s.NativeVersionLimit, plan.Generations)
		if err == nil && len(listed) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		slices.SortFunc(listed, func(a, b store.AnsibleProxyListed) int {
			return semver.MustParse(b.Version).Compare(semver.MustParse(a.Version))
		})
		collection := base + "v3/collections/" + namespace + "/" + name + "/"
		if len(parts) == 4 {
			marker := ansibleProxyEpoch + "," + plan.CatalogDigest
			for _, v := range listed {
				marker += "," + v.Version
			}
			writeJSON(w, http.StatusOK, map[string]any{"namespace": namespace, "name": name, "href": collection,
				"created_at": ansibleProxyEpoch, "updated_at": marker, "deprecated": false, "versions_url": collection + "versions/",
				"highest_version": map[string]string{"version": listed[0].Version, "href": collection + "versions/" + listed[0].Version + "/"}})
			return
		}
		out := make([]map[string]any, 0, len(listed))
		for _, v := range listed {
			out = append(out, map[string]any{"version": v.Version, "href": collection + "versions/" + v.Version + "/",
				"created_at": ansibleProxyEpoch, "updated_at": ansibleProxyEpoch})
		}
		writeJSON(w, http.StatusOK, map[string]any{"meta": map[string]int{"count": len(out)},
			"links": map[string]any{"first": nil, "previous": nil, "next": nil, "last": nil}, "data": out})
	default:
		namespace, name, version, _, ok := galaxy.ParsePinnedPath(p)
		if !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		catalog, err := s.resolveProxy(ctx, i, repo, store.AnsibleProxyCatalogPath(namespace, name), force)
		if err != nil {
			respondErr(w, err)
			return
		}
		plan := store.AnsibleProxyAdmission{CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}
		if _, plan, err = s.ansibleProxyAdmitDetail(ctx, i, repo, namespace, name, version, plan, force); err != nil {
			respondErr(w, err)
			return
		}
		if _, err := s.DB.AnsibleProxyBinding(ctx, i, repo, p, plan); err != nil {
			respondErr(w, err)
			return
		}
		resolved, err := s.resolveProxy(context.WithValue(ctx, ansibleProxyContextKey{}, &plan), i, repo, p, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		resolved.ansibleProxy = &plan
		resolved.admissions = append(resolved.admissions, plan.Generations...)
		s.serveResolvedArtifact(w, r, i, resolved)
	}
}

// ansibleProxyAdmitDetail admits the detail of a version the catalog lists.
// The detail is fetched from the source only for a listed version.
func (s *Server) ansibleProxyAdmitDetail(ctx context.Context, i store.Identity, repo store.Repository, namespace, name, version string, plan store.AnsibleProxyAdmission, force bool) (store.Artifact, store.AnsibleProxyAdmission, error) {
	if err := s.DB.AnsibleProxyCatalogLists(ctx, i, repo, namespace, name, version, plan); err != nil {
		return store.Artifact{}, plan, err
	}
	detail, err := s.resolveProxy(context.WithValue(ctx, ansibleProxyContextKey{}, &plan), i, repo, store.AnsibleProxyVersionPath(namespace, name, version), force)
	if err != nil {
		return store.Artifact{}, plan, err
	}
	plan.DetailDigest = detail.artifact.Digest
	plan.Generations = append(slices.Clip(plan.Generations), detail.admissions...)
	return detail.artifact, plan, nil
}

// ansibleProxyDetail answers a version detail a client may use.
func (s *Server) ansibleProxyDetail(ctx context.Context, i store.Identity, repo store.Repository, namespace, name, version string, plan store.AnsibleProxyAdmission, force bool) (galaxy.VersionDetail, store.AnsibleProxyAdmission, error) {
	_, plan, err := s.ansibleProxyAdmitDetail(ctx, i, repo, namespace, name, version, plan, force)
	if err != nil {
		return galaxy.VersionDetail{}, plan, err
	}
	detail, err := s.DB.AnsibleProxyVersion(ctx, i, repo, namespace, name, version, plan)
	return detail, plan, err
}

func (s *Server) writeAnsibleProxyVersion(w http.ResponseWriter, base string, d galaxy.VersionDetail) {
	file := galaxy.FileName(d.Namespace, d.Name, d.Version)
	// The source's signatures pass through for clients to verify with their
	// own keyring.
	signatures := make([]map[string]any, 0, len(d.Signatures))
	for _, signature := range d.Signatures {
		signatures = append(signatures, map[string]any{"signature": signature.Signature, "pubkey_fingerprint": signature.Fingerprint, "signing_service": nil})
	}
	href := base + "v3/collections/" + d.Namespace + "/" + d.Name + "/versions/" + d.Version + "/"
	writeJSON(w, http.StatusOK, map[string]any{"namespace": map[string]string{"name": d.Namespace}, "collection": map[string]string{"name": d.Name},
		"name": d.Name, "version": d.Version, "href": href, "download_url": s.url(base + galaxy.PinnedPath(d.Namespace, d.Name, d.Version, d.Digest)),
		"artifact":   map[string]any{"filename": file, "sha256": d.Digest, "size": d.Size},
		"metadata":   map[string]any{"dependencies": d.Dependencies},
		"signatures": signatures, "created_at": ansibleProxyEpoch, "updated_at": ansibleProxyEpoch})
}

func (s *Server) fillAnsibleProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchAnsibleProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchAnsibleProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	config := *repo.Settings.Upstream
	namespace, name, catalog := store.ParseAnsibleProxyCatalogPath(lease.Path)
	var version string
	var plan *store.AnsibleProxyAdmission
	var detail galaxy.VersionDetail
	if !catalog {
		plan, _ = ctx.Value(ansibleProxyContextKey{}).(*store.AnsibleProxyAdmission)
		if plan == nil {
			return store.RetrievalResult{Failure: "upstream_ansible_binding_changed"}
		}
		var ok bool
		if namespace, name, version, ok = store.ParseAnsibleProxyVersionPath(lease.Path); ok {
			if s.DB.AnsibleProxyCatalogLists(ctx, i, repo, namespace, name, version, *plan) != nil {
				return store.RetrievalResult{Failure: "upstream_ansible_binding_changed"}
			}
		} else {
			var err error
			if detail, err = s.DB.AnsibleProxyBinding(ctx, i, repo, lease.Path, *plan); err != nil {
				return store.RetrievalResult{Failure: "upstream_ansible_binding_changed"}
			}
			// The detail admitted this URL inside the source or a configured
			// download source; that source's own credential is sent.
			if config, err = downloadSource(repo, detail.URL); err != nil {
				return store.RetrievalResult{Failure: "upstream_authority_failure"}
			}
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
	if catalog {
		return s.fetchAnsibleProxyCatalog(ctx, i, repo, lease, endpoint, namespace, name)
	}
	validators := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}, "Accept": {"application/json"}}
	var response *http.Response
	if version != "" {
		response, err = endpoint.GetIndex(ctx, "v3/collections/"+namespace+"/"+name+"/versions/"+version, validators)
	} else {
		// Galaxy NG redirects an artifact to a signed URL on its content
		// path and then to its object storage: each hop is followed only
		// into the source or a configured download source.
		validators.Del("Accept")
		var release func()
		if response, release, err = s.getDelivery(ctx, i, repo, detail.URL, validators); err == nil {
			defer release()
		}
	}
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, AnsibleProxy: plan}
	if failure := s.ansibleProxyResponse(response, repo, lease, &result); failure != "" || response.StatusCode != http.StatusOK {
		result.Failure = failure
		return result
	}
	result.ETag, result.Modified = response.Header.Get("ETag"), response.Header.Get("Last-Modified")
	if len(result.ETag) > 1024 || len(result.Modified) > 128 {
		result.Failure = "upstream_header_limit"
		return result
	}
	if version != "" {
		result.Failure = s.stageAnsibleProxyVersion(ctx, i, repo, namespace, name, version, response.Body, &result)
	} else {
		result.Failure = s.stageAnsibleProxyArchive(ctx, i, detail, response, &result)
	}
	return result
}

// ansibleProxyResponse applies the cache policy to one source response. A
// 404 is a negative result; other failures keep any admitted copy stale.
func (s *Server) ansibleProxyResponse(response *http.Response, repo store.Repository, lease store.Retrieval, result *store.RetrievalResult) string {
	var err error
	switch response.StatusCode {
	case http.StatusOK, http.StatusNotModified:
		if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, response.StatusCode); err != nil {
			return "upstream_cache_policy_failure"
		}
		if !cargoIdentityEncoding(response) {
			return "unexpected_upstream_encoding"
		}
		return ""
	case http.StatusNotFound:
		repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, response.StatusCode)
		return ""
	default:
		if response.StatusCode >= 500 {
			return "transient_upstream_failure"
		}
		return "upstream_rejected_request"
	}
}

// fetchAnsibleProxyCatalog reads every page of the collection's version list
// with the limit and offset this proxy chooses; the source's own pagination
// links are not followed. The pages are one generation, so no validators
// are kept.
func (s *Server) fetchAnsibleProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint, namespace, name string) store.RetrievalResult {
	limit := min(s.NativeVersionLimit, galaxy.MaxListingVersions)
	seen := map[string]bool{}
	var result store.RetrievalResult
	for offset, total := 0, -1; total < 0 || offset < total; {
		response, err := endpoint.GetPage(ctx, "v3/collections/"+namespace+"/"+name+"/versions", galaxy.PageSize, offset, http.Header{"Accept": {"application/json"}})
		if err != nil {
			return store.RetrievalResult{Failure: cargoTransportFailure(err)}
		}
		page := store.RetrievalResult{Status: response.StatusCode}
		failure := s.ansibleProxyResponse(response, repo, lease, &page)
		if offset == 0 {
			result = page
		}
		if failure != "" || response.StatusCode != http.StatusOK {
			response.Body.Close()
			if offset > 0 && failure == "" {
				failure = "upstream_metadata_invalid"
			}
			result.Failure = failure
			return result
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, galaxy.MaxPageBytes+1))
		response.Body.Close()
		if err != nil || len(raw) > galaxy.MaxPageBytes {
			result.Failure = "upstream_metadata_budget"
			return result
		}
		parsed, err := galaxy.ParseVersionsPage(raw)
		if err != nil || total >= 0 && parsed.Count != total {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		if parsed.Count > limit {
			result.Failure = "upstream_metadata_budget"
			return result
		}
		total = parsed.Count
		if parsed.Entries == 0 && offset < total {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		for _, version := range parsed.Versions {
			seen[version] = true
		}
		offset += parsed.Entries
	}
	versions := make([]string, 0, len(seen))
	for version := range seen {
		versions = append(versions, version)
	}
	slices.Sort(versions)
	result.Failure = s.stageAnsibleProxyMetadata(ctx, i, store.AnsibleProxyCatalogMedia, store.AnsibleProxyCatalog{Versions: versions}, &result)
	return result
}

func (s *Server) stageAnsibleProxyMetadata(ctx context.Context, i store.Identity, media string, value any, result *store.RetrievalResult) string {
	metadata, err := json.Marshal(value, json.Deterministic(true))
	if err != nil || len(metadata) > 1<<20 {
		return "upstream_metadata_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &object, media, metadata
	return ""
}

// stageAnsibleProxyVersion admits a version detail whose download URL lies
// inside the configured source or a configured download source, resolved as
// ansible-galaxy resolves it. Other details are refused, so no credential is
// sent elsewhere.
func (s *Server) stageAnsibleProxyVersion(ctx context.Context, i store.Identity, repo store.Repository, namespace, name, version string, input io.Reader, result *store.RetrievalResult) string {
	raw, err := io.ReadAll(io.LimitReader(input, galaxy.MaxPageBytes+1))
	if err != nil || len(raw) > galaxy.MaxPageBytes {
		return "upstream_metadata_budget"
	}
	detail, err := galaxy.ParseVersionDetail(raw, namespace, name, version)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	source, err := url.Parse(repo.Settings.Upstream.URL)
	if err != nil {
		return "upstream_authority_failure"
	}
	link, err := url.Parse(detail.URL)
	if err != nil || link.Scheme == "" && !strings.HasPrefix(link.Path, "/") || link.Opaque != "" {
		return "upstream_metadata_invalid"
	}
	detail.URL = source.ResolveReference(link).String()
	if _, err := downloadSource(repo, detail.URL); err != nil {
		return "upstream_download_outside_source"
	}
	return s.stageAnsibleProxyMetadata(ctx, i, store.AnsibleProxyVersionMedia, detail, result)
}

// stageAnsibleProxyArchive stores the artifact under the advertised digest
// and inspects it with the hosted rules. Different bytes fail the fill.
func (s *Server) stageAnsibleProxyArchive(ctx context.Context, i store.Identity, detail galaxy.VersionDetail, response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > galaxy.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, galaxy.MaxArchiveBytes+1), detail.Digest, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > galaxy.MaxArchiveBytes {
		return "upstream_transfer_failure"
	}
	if object.Size != detail.Size {
		return "upstream_integrity_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	collection, err := galaxy.Inspect(ctx, file, object.Size)
	if err != nil {
		return "upstream_archive_invalid"
	}
	encoded, err := json.Marshal(store.AnsibleCollection{Collection: collection, Validated: true}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.AnsibleCollectionMedia, encoded
	return ""
}
