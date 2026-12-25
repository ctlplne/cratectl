// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"cmp"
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
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
)

// terraformProxyDocumentBytes bounds one upstream discovery document,
// version list or download description.
const terraformProxyDocumentBytes = 8 << 20

// terraformProxySmallBytes bounds an upstream SHA256SUMS file.
const terraformProxySmallBytes = 64 << 10

// terraformProxyPlatformKey carries the platform whose download description
// a provider version fill reads.
type terraformProxyPlatformKey struct{}

func terraformReadOnlyProxy(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return false
	}
	w.Header().Set("Allow", "GET, HEAD")
	fail(w, 405, "terraform_proxy_read_only", "A Terraform proxy is read-only; publish to a hosted repository.")
	return true
}

// terraformProxyDiscover fills the remote's service discovery document.
func (s *Server) terraformProxyDiscover(ctx context.Context, i store.Identity, repo store.Repository, force bool) (store.TerraformProxyDiscovery, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, store.TerraformProxyDiscoveryPath, force)
	if err != nil {
		return store.TerraformProxyDiscovery{}, err
	}
	c, err := store.DecodeTerraformProxyCatalog(resolved.artifact, s.NativeVersionLimit)
	if err != nil {
		return store.TerraformProxyDiscovery{}, err
	}
	return *c.Discovery, nil
}

func terraformNewestVersions(versions []store.TerraformProxyVersion) {
	slices.SortStableFunc(versions, func(a, b store.TerraformProxyVersion) int {
		left, _ := semver.StrictNewVersion(a.Version)
		right, _ := semver.StrictNewVersion(b.Version)
		return right.Compare(left)
	})
}

// terraformProxyModuleVersions lists the remote's versions of one module
// under current policy, newest first. A listing withdraws a version while its
// cached archive is denied or deleted, its fill failed within the retry
// window, or its archive never verified; under review it lists only cached,
// allowed archives. Otherwise (a download) only denial and deletion withdraw
// a version, so a direct request retries a fill that did not verify.
func (s *Server) terraformProxyModuleVersions(ctx context.Context, i store.Identity, repo store.Repository, address tfmodule.Address, force, listing bool) ([]store.TerraformProxyVersion, error) {
	if _, err := s.terraformProxyDiscover(ctx, i, repo, force); err != nil {
		return nil, err
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.TerraformProxyModuleCatalogPath(address), force)
	if err != nil {
		return nil, err
	}
	listed, err := store.DecodeTerraformProxyCatalog(catalog.artifact, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	withdrawn, err := s.DB.TerraformProxyWithdrawn(ctx, i, repo.Name, tfmodule.ArchiveDirectory+address.Key()+"/", s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	withdraws := withdrawn.Withdrawn
	if !listing {
		withdraws = func(p string) bool { return withdrawn.Policy[p] }
	}
	// Through a reviewed group, only allowed cached versions are listed.
	via, _ := ctx.Value(terraformGroupVia{}).(store.Repository)
	var allowed map[string]bool
	if listing && (repo.RequireReview || via.RequireReview) {
		entries, err := s.DB.TerraformModulesReviewed(ctx, i, repo.Name, &address, via.RequireReview, s.NativeVersionLimit)
		if err != nil {
			return nil, err
		}
		allowed = map[string]bool{}
		for _, e := range entries {
			allowed[e.Module.Version] = true
		}
	}
	var visible []store.TerraformProxyVersion
	for _, v := range listed.Versions {
		if !withdraws(tfmodule.ArchivePath(address, v.Version)) && (allowed == nil || allowed[v.Version]) {
			visible = append(visible, v)
		}
	}
	terraformNewestVersions(visible)
	return visible, nil
}

func (s *Server) terraformProxyVersions(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfmodule.Address) {
	visible, err := s.terraformProxyModuleVersions(r.Context(), i, repo, address, forceRefresh(r), true)
	if err == nil && len(visible) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	versions := make([]map[string]string, 0, len(visible))
	for _, v := range visible {
		versions = append(versions, map[string]string{"version": v.Version})
	}
	s.writeTerraformJSON(w, r, map[string]any{"modules": []any{map[string]any{"versions": versions}}})
}

// terraformProxyDownload fills a listed module version, then answers as a
// hosted repository does, with a grant for the cached archive. Under review
// the fill still caches an unlisted version so it can be assessed.
func (s *Server) terraformProxyDownload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfmodule.Address, version string) {
	ctx, force := r.Context(), forceRefresh(r)
	listed, err := s.terraformProxyModuleVersions(ctx, i, repo, address, force, false)
	if err == nil && !slices.ContainsFunc(listed, func(v store.TerraformProxyVersion) bool { return v.Version == version }) {
		err = store.ErrNotFound
	}
	if err == nil {
		_, err = s.resolveProxy(ctx, i, repo, tfmodule.ArchivePath(address, version), force)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.terraformDownload(w, r, i, repo, address, version)
}

// terraformProxyProviderVersions lists the remote's versions of one provider
// under current policy, newest first, with the platforms still offered. A
// listing withdraws a version while its SHA256SUMS, signature or key is
// withdrawn as for modules, and a platform while its zip is. Under review it
// lists only complete cached versions whose files are all allowed, with the
// platforms whose zips are. A download is withdrawn only by denial and
// deletion.
func (s *Server) terraformProxyProviderVersions(ctx context.Context, i store.Identity, repo store.Repository, address tfprovider.Address, force, listing bool) ([]store.TerraformProxyVersion, error) {
	if _, err := s.terraformProxyDiscover(ctx, i, repo, force); err != nil {
		return nil, err
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.TerraformProxyProviderCatalogPath(address), force)
	if err != nil {
		return nil, err
	}
	listed, err := store.DecodeTerraformProxyCatalog(catalog.artifact, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	withdrawn, err := s.DB.TerraformProxyWithdrawn(ctx, i, repo.Name, tfprovider.Directory+address.Key()+"/", s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	withdraws := withdrawn.Withdrawn
	if !listing {
		withdraws = func(p string) bool { return withdrawn.Policy[p] }
	}
	via, _ := ctx.Value(terraformGroupVia{}).(store.Repository)
	var complete map[string]terraformProviderVersion
	if listing && (repo.RequireReview || via.RequireReview) {
		versions, _, err := s.terraformProviderVersions(ctx, i, repo, address)
		if err != nil {
			return nil, err
		}
		complete = map[string]terraformProviderVersion{}
		for _, v := range versions {
			complete[v.version] = v
		}
	}
	var visible []store.TerraformProxyVersion
	for _, v := range listed.Versions {
		file := func(name string) string { return tfprovider.FilePath(address, v.Version, name) }
		if withdraws(file(tfprovider.SumsName(address, v.Version))) || withdraws(file(tfprovider.SignatureName(address, v.Version))) || withdraws(file(tfprovider.KeyFile)) {
			continue
		}
		cached, ok := complete[v.Version]
		if complete != nil && !ok {
			continue
		}
		var platforms []store.TerraformProxyPlatform
		for _, p := range v.Platforms {
			if withdraws(file(tfprovider.ZipName(address, v.Version, p.OS, p.Arch))) {
				continue
			}
			if complete != nil && !slices.ContainsFunc(cached.zips, func(e store.TerraformProviderEntry) bool { return e.File.OS == p.OS && e.File.Arch == p.Arch }) {
				continue
			}
			platforms = append(platforms, p)
		}
		if len(platforms) > 0 {
			v.Platforms = platforms
			visible = append(visible, v)
		}
	}
	terraformNewestVersions(visible)
	return visible, nil
}

func (s *Server) terraformProxyProviderVersionList(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfprovider.Address) {
	visible, err := s.terraformProxyProviderVersions(r.Context(), i, repo, address, forceRefresh(r), true)
	if err == nil && len(visible) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(visible))
	for _, v := range visible {
		platforms := make([]map[string]string, 0, len(v.Platforms))
		for _, p := range v.Platforms {
			platforms = append(platforms, map[string]string{"os": p.OS, "arch": p.Arch})
		}
		out = append(out, map[string]any{"version": v.Version, "protocols": v.Protocols, "platforms": platforms})
	}
	s.writeTerraformJSON(w, r, map[string]any{"versions": out})
}

// terraformProxyProviderDownload fills one listed platform of a provider
// version as a publisher uploads one: SHA256SUMS, verified against its
// signature with a key the remote serves, then the signature and key, then
// the zip at the digest SHA256SUMS lists. It then answers as a hosted
// repository does, from the cached files under current policy.
func (s *Server) terraformProxyProviderDownload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfprovider.Address, version, os, arch string) {
	ctx, force := r.Context(), forceRefresh(r)
	if !tfprovider.ValidVersion(version) || !tfprovider.ValidPlatform(os, arch) {
		respondErr(w, store.ErrNotFound)
		return
	}
	listed, err := s.terraformProxyProviderVersions(ctx, i, repo, address, force, false)
	if err == nil && !slices.ContainsFunc(listed, func(v store.TerraformProxyVersion) bool {
		return v.Version == version && slices.Contains(v.Platforms, store.TerraformProxyPlatform{OS: os, Arch: arch})
	}) {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	fill := context.WithValue(ctx, terraformProxyPlatformKey{}, store.TerraformProxyPlatform{OS: os, Arch: arch})
	for _, name := range []string{tfprovider.SumsName(address, version), tfprovider.SignatureName(address, version), tfprovider.KeyFile,
		tfprovider.ZipName(address, version, os, arch)} {
		if _, err := s.resolveProxy(fill, i, repo, tfprovider.FilePath(address, version, name), force); err != nil && !errors.Is(err, store.ErrDenied) {
			respondErr(w, err)
			return
		}
	}
	s.terraformProviderDownload(w, r, i, repo, address, version, os, arch)
}

func (s *Server) fillTerraformProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	result := s.fetchTerraformProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

// terraformRemote is one fill's view of the remote registry.
type terraformRemote struct {
	s        *Server
	i        store.Identity
	repo     store.Repository
	endpoint *upstream.Endpoint
}

// resolve turns a reference in a document fetched from base into an
// absolute URL the configured upstream authority admits.
func (t terraformRemote) resolve(base, ref string) (string, bool) {
	b, err := url.Parse(base)
	if err != nil || len(ref) > 2048 {
		return "", false
	}
	u, err := b.Parse(ref)
	if err != nil {
		return "", false
	}
	return u.String(), t.endpoint.AllowsURL(u.String())
}

// document reads one bounded JSON document. found is false for 404.
func (t terraformRemote) document(ctx context.Context, raw string, into any) (found bool, failure string) {
	response, err := t.endpoint.GetURL(ctx, raw, nil)
	if err != nil {
		return false, cargoTransportFailure(err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return false, ""
	case response.StatusCode >= 500:
		return false, "transient_upstream_failure"
	case response.StatusCode != http.StatusOK:
		return false, "upstream_rejected_request"
	case !cargoIdentityEncoding(response):
		return false, "unexpected_upstream_encoding"
	}
	raw2, err := io.ReadAll(io.LimitReader(response.Body, terraformProxyDocumentBytes+1))
	if err != nil || len(raw2) > terraformProxyDocumentBytes {
		return false, "upstream_metadata_budget"
	}
	if json.Unmarshal(raw2, into) != nil {
		return false, "upstream_metadata_invalid"
	}
	return true, ""
}

// terraformProviderDescription is the remote's answer to one platform's
// download request.
type terraformProviderDescription struct {
	Filename  string `json:"filename"`
	Download  string `json:"download_url"`
	Sums      string `json:"shasums_url"`
	Signature string `json:"shasums_signature_url"`
	Shasum    string `json:"shasum"`
	Keys      struct {
		GPG []struct {
			KeyID string `json:"key_id"`
			Armor string `json:"ascii_armor"`
		} `json:"gpg_public_keys"`
	} `json:"signing_keys"`
}

func (s *Server) fetchTerraformProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	credential, err := s.credential(i.Tenant, *repo.Settings.Upstream)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(*repo.Settings.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	t := terraformRemote{s: s, i: i, repo: repo, endpoint: endpoint}
	if lease.Path == store.TerraformProxyDiscoveryPath {
		return t.discover(ctx, lease)
	}
	cached, err := s.DB.TerraformProxyCached(ctx, i, repo.Name, store.TerraformProxyDiscoveryPath)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	discovery, err := store.DecodeTerraformProxyCatalog(cached, s.NativeVersionLimit)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	d := *discovery.Discovery
	kind, module, provider, catalog := store.ParseTerraformProxyCatalogPath(lease.Path)
	switch {
	case catalog && kind == store.TerraformModuleVersions && d.Modules != "":
		return t.moduleVersions(ctx, lease, d.Modules+module.Key()+"/versions")
	case catalog && kind == store.TerraformProviderVersions && d.Providers != "":
		return t.providerVersions(ctx, lease, d.Providers+provider.Key()+"/versions")
	case catalog:
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	// A cached module archive or provider file is a verified version's bytes
	// and never changes: a refresh keeps it without asking the remote, so a
	// remote that later serves other bytes cannot replace or withdraw it.
	if cached, err := s.DB.TerraformProxyCached(ctx, i, repo.Name, lease.Path); err == nil {
		return store.RetrievalResult{Status: http.StatusOK, Object: &blob.Object{Digest: cached.Digest, Size: cached.Size}, MediaType: cached.MediaType,
			Metadata: cached.Metadata, FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.RetrievalResult{Failure: "upstream_terraform_binding_changed"}
	}
	if address, version, ok := tfmodule.ParseArchivePath(lease.Path); ok && d.Modules != "" {
		return t.moduleArchive(ctx, lease, address, version, d.Modules+address.Key()+"/"+version+"/download")
	}
	if address, version, file, ok := tfprovider.ParseFilePath(lease.Path); ok && d.Providers != "" {
		return t.providerFile(ctx, lease, address, version, file, d.Providers+address.Key()+"/"+version+"/download/")
	}
	return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
}

// catalog stages a checked document as a catalog.
func (t terraformRemote) catalog(ctx context.Context, c store.TerraformProxyCatalog, result store.RetrievalResult) store.RetrievalResult {
	metadata, err := json.Marshal(c, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Status = http.StatusOK
	result.Object, result.MediaType, result.Metadata = &object, store.TerraformProxyCatalogMedia, metadata
	return result
}

// policy reads the cache lifetimes of a successful response.
func (t terraformRemote) policy(response *http.Response, lease store.Retrieval) (store.RetrievalResult, bool) {
	result := store.RetrievalResult{Status: http.StatusOK}
	var err error
	result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, t.repo, lease, http.StatusOK)
	if err != nil {
		return store.RetrievalResult{Status: response.StatusCode, Failure: "upstream_cache_policy_failure"}, false
	}
	return result, true
}

func (t terraformRemote) negative(response *http.Response, lease store.Retrieval) store.RetrievalResult {
	repo := t.repo
	repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
	result := store.RetrievalResult{Status: http.StatusNotFound}
	result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, http.StatusNotFound)
	return result
}

// delivery fetches raw from the upstream or a download source, following
// redirects only into them, with get's status and encoding rules.
func (t terraformRemote) delivery(ctx context.Context, raw string) (*http.Response, func(), string) {
	response, release, err := t.s.getDelivery(ctx, t.i, t.repo, raw, nil)
	if err != nil {
		return nil, func() {}, cargoTransportFailure(err)
	}
	if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusNotFound {
		if response.StatusCode == http.StatusOK && !cargoIdentityEncoding(response) {
			response.Body.Close()
			release()
			return nil, func() {}, "unexpected_upstream_encoding"
		}
		return response, release, ""
	}
	response.Body.Close()
	release()
	if response.StatusCode >= 500 {
		return nil, func() {}, "transient_upstream_failure"
	}
	return nil, func() {}, "upstream_rejected_request"
}

func (t terraformRemote) get(ctx context.Context, raw string) (*http.Response, string) {
	response, err := t.endpoint.GetURL(ctx, raw, nil)
	if err != nil {
		return nil, cargoTransportFailure(err)
	}
	if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusNotFound {
		if response.StatusCode == http.StatusOK && !cargoIdentityEncoding(response) {
			response.Body.Close()
			return nil, "unexpected_upstream_encoding"
		}
		return response, ""
	}
	response.Body.Close()
	if response.StatusCode >= 500 {
		return nil, "transient_upstream_failure"
	}
	return nil, "upstream_rejected_request"
}

// discover reads the remote's service discovery. Its module and provider
// bases must lie inside the configured upstream.
func (t terraformRemote) discover(ctx context.Context, lease store.Retrieval) store.RetrievalResult {
	response, err := t.endpoint.Get(ctx, ".well-known/terraform.json", nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		failure := "upstream_rejected_request"
		if response.StatusCode >= 500 {
			failure = "transient_upstream_failure"
		}
		return store.RetrievalResult{Status: response.StatusCode, Failure: failure}
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
	var services map[string]any
	if err != nil || len(raw) > 64<<10 || !cargoIdentityEncoding(response) || json.Unmarshal(raw, &services) != nil {
		return store.RetrievalResult{Status: response.StatusCode, Failure: "upstream_metadata_invalid"}
	}
	here := response.Request.URL.String()
	d := store.TerraformProxyDiscovery{}
	for key, into := range map[string]*string{"modules.v1": &d.Modules, "providers.v1": &d.Providers} {
		ref, ok := services[key].(string)
		if !ok {
			continue
		}
		if !strings.HasSuffix(ref, "/") {
			ref += "/"
		}
		resolved, allowed := t.resolve(here, ref)
		if !allowed || !store.ValidTerraformProxyBase(resolved) {
			return store.RetrievalResult{Status: response.StatusCode, Failure: "upstream_terraform_location_unsupported"}
		}
		*into = resolved
	}
	if d.Modules == "" && d.Providers == "" {
		return store.RetrievalResult{Status: response.StatusCode, Failure: "upstream_metadata_invalid"}
	}
	return t.catalog(ctx, store.TerraformProxyCatalog{Discovery: &d}, result)
}

// moduleVersions keeps the remote's well-formed module versions.
func (t terraformRemote) moduleVersions(ctx context.Context, lease store.Retrieval, raw string) store.RetrievalResult {
	response, failure := t.get(ctx, raw)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	var remote struct {
		Modules []struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		} `json:"modules"`
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, terraformProxyDocumentBytes+1))
	if err != nil || len(body) > terraformProxyDocumentBytes {
		return store.RetrievalResult{Failure: "upstream_metadata_budget"}
	}
	if json.Unmarshal(body, &remote) != nil || len(remote.Modules) != 1 {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	var c store.TerraformProxyCatalog
	seen := map[string]bool{}
	for _, v := range remote.Modules[0].Versions {
		if !tfmodule.ValidVersion(v.Version) || seen[v.Version] {
			continue
		}
		if len(c.Versions) == t.s.NativeVersionLimit {
			return store.RetrievalResult{Failure: "upstream_metadata_budget"}
		}
		seen[v.Version] = true
		c.Versions = append(c.Versions, store.TerraformProxyVersion{Version: v.Version})
	}
	return t.catalog(ctx, c, result)
}

// providerVersions keeps the remote's well-formed provider versions, each
// with its valid protocols and platforms.
func (t terraformRemote) providerVersions(ctx context.Context, lease store.Retrieval, raw string) store.RetrievalResult {
	response, failure := t.get(ctx, raw)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	var remote struct {
		Versions []struct {
			Version   string                         `json:"version"`
			Protocols []string                       `json:"protocols"`
			Platforms []store.TerraformProxyPlatform `json:"platforms"`
		} `json:"versions"`
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, terraformProxyDocumentBytes+1))
	if err != nil || len(body) > terraformProxyDocumentBytes {
		return store.RetrievalResult{Failure: "upstream_metadata_budget"}
	}
	if json.Unmarshal(body, &remote) != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	var c store.TerraformProxyCatalog
	seen := map[string]bool{}
	for _, v := range remote.Versions {
		entry := store.TerraformProxyVersion{Version: v.Version}
		for _, p := range v.Protocols {
			if tfprovider.ValidProtocol(p) && !slices.Contains(entry.Protocols, p) && len(entry.Protocols) < tfprovider.MaxProtocols {
				entry.Protocols = append(entry.Protocols, p)
			}
		}
		for _, p := range v.Platforms {
			if tfprovider.ValidPlatform(p.OS, p.Arch) && !slices.Contains(entry.Platforms, p) && len(entry.Platforms) < 64 {
				entry.Platforms = append(entry.Platforms, p)
			}
		}
		if !tfprovider.ValidVersion(v.Version) || seen[v.Version] || len(entry.Protocols) == 0 || len(entry.Platforms) == 0 {
			continue
		}
		if len(c.Versions) == t.s.NativeVersionLimit {
			return store.RetrievalResult{Failure: "upstream_metadata_budget"}
		}
		seen[v.Version] = true
		c.Versions = append(c.Versions, entry)
	}
	return t.catalog(ctx, c, result)
}

// terraformModuleLocation accepts a download location that names a gzip
// tar archive by URL: no go-getter forced getter, subdirectory or archive
// override.
func terraformModuleLocation(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(raw, "::") || u.RawQuery != "" || u.Fragment != "" || strings.Contains(strings.TrimPrefix(u.Path, "/"), "//") {
		return false
	}
	return strings.HasSuffix(u.Path, ".tar.gz") || strings.HasSuffix(u.Path, ".tgz")
}

// moduleArchive asks the remote where one module version is, fetches the
// archive from there and inspects it with the publication rules. A module
// kept in git, as public registries answer, is fetched as its host's
// archive of the tag or commit when the host is one of the proxy's module
// git archive hosts (ADR 0210).
func (t terraformRemote) moduleArchive(ctx context.Context, lease store.Retrieval, address tfmodule.Address, version, raw string) store.RetrievalResult {
	response, err := t.endpoint.GetURL(ctx, raw, nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	location := response.Header.Get("X-Terraform-Get")
	switch response.StatusCode {
	case http.StatusNoContent:
	case http.StatusOK:
		var described struct {
			Location string `json:"location"`
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
		if location == "" && (err != nil || len(body) > 64<<10 || json.Unmarshal(body, &described) != nil) {
			response.Body.Close()
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		location = cmp.Or(location, described.Location)
	case http.StatusNotFound:
		response.Body.Close()
		return t.negative(response, lease)
	default:
		response.Body.Close()
		if response.StatusCode >= 500 {
			return store.RetrievalResult{Failure: "transient_upstream_failure"}
		}
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	}
	response.Body.Close()
	var source, dir string
	resolved, allowed := t.resolve(raw, location)
	if location == "" || !allowed || !terraformModuleLocation(resolved) {
		archiveURL, subdir, ok := tfmodule.GitSource(t.repo.Settings.ModuleGitArchives, location)
		if _, err := downloadSource(t.repo, archiveURL); !ok || err != nil {
			return store.RetrievalResult{Failure: "upstream_terraform_location_unsupported"}
		}
		resolved, source, dir = archiveURL, location, subdir
	}
	var archive *http.Response
	var failure string
	if source != "" {
		// The git host is a download source; its archives may redirect, as
		// GitHub's do to codeload, into the source or another download source.
		var release func()
		archive, release, failure = t.delivery(ctx, resolved)
		defer release()
	} else {
		archive, failure = t.get(ctx, resolved)
	}
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer archive.Body.Close()
	if archive.StatusCode == http.StatusNotFound {
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	}
	result, ok := t.policy(archive, lease)
	if !ok {
		return result
	}
	if archive.ContentLength > tfmodule.MaxArchiveBytes {
		return store.RetrievalResult{Failure: "upstream_archive_budget"}
	}
	object, failure := t.put(ctx, archive.Body, "", archive.ContentLength, tfmodule.MaxArchiveBytes)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	file, err := t.s.Blobs.OpenVerified(ctx, t.i.Tenant, object.Digest, object.Size)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	}
	var root []string
	if source != "" {
		root, dir, err = tfmodule.InspectGitArchive(ctx, file, object.Size, dir)
	} else {
		root, err = tfmodule.Inspect(ctx, file, object.Size)
	}
	file.Close()
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_archive_invalid"}
	}
	metadata, err := json.Marshal(store.TerraformModule{Namespace: strings.ToLower(address.Namespace), Name: strings.ToLower(address.Name),
		System: strings.ToLower(address.System), Version: version, RootFiles: root, Validated: true, Source: source, Dir: dir}, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.TerraformModuleMedia, metadata
	return result
}

// put stages exact bytes, at the expected digest when one is listed.
func (t terraformRemote) put(ctx context.Context, body io.Reader, expected string, length, limit int64) (blob.Object, string) {
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, io.LimitReader(body, limit+1), expected, length)
	switch {
	case errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity):
		return object, "upstream_integrity_failure"
	case err != nil || object.Size > limit:
		return object, "upstream_transfer_failure"
	}
	return object, ""
}

// small reads one bounded upstream file into memory.
func (t terraformRemote) small(ctx context.Context, raw string, limit int) ([]byte, http.Header, string) {
	response, failure := t.get(ctx, raw)
	if failure != "" {
		return nil, nil, failure
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, nil, "upstream_rejected_request"
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(body) > limit {
		return nil, nil, "upstream_metadata_budget"
	}
	return body, response.Header, ""
}

// cachedSmall reads a cached provider file of this repository.
func (t terraformRemote) cachedSmall(ctx context.Context, p string, limit int) (store.Artifact, store.TerraformProviderFile, []byte, bool) {
	a, err := t.s.DB.TerraformProxyCached(ctx, t.i, t.repo.Name, p)
	if err != nil {
		return a, store.TerraformProviderFile{}, nil, false
	}
	f, err := store.ValidateTerraformProviderArtifact(a)
	if err != nil {
		return a, f, nil, false
	}
	body, err := t.s.readSmallArtifact(ctx, t.i.Tenant, a, limit)
	return a, f, body, err == nil
}

// verify checks a SHA256SUMS signature with the keys the remote serves and
// returns the verifying primary key ID and its armor.
func verifyTerraformRelease(described terraformProviderDescription, signature, sums []byte) (string, string, bool) {
	for _, key := range described.Keys.GPG {
		if id, err := crypt.VerifyOpenPGPDetached([]byte(key.Armor), signature, sums); err == nil {
			return id, key.Armor, true
		}
	}
	return "", "", false
}

// providerFile fills one file of a provider version. SHA256SUMS must verify
// against its signature with a key the remote serves; the signature and key
// must verify the cached SHA256SUMS with the same key; a zip must have the
// digest the cached SHA256SUMS lists.
func (t terraformRemote) providerFile(ctx context.Context, lease store.Retrieval, address tfprovider.Address, version, file, base string) store.RetrievalResult {
	role, os, arch, known := tfprovider.Role(address, version, file)
	if !known || role == tfprovider.RoleManifest {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	cachedCatalog, err := t.s.DB.TerraformProxyCached(ctx, t.i, t.repo.Name, store.TerraformProxyProviderCatalogPath(address))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	catalog, err := store.DecodeTerraformProxyCatalog(cachedCatalog, t.s.NativeVersionLimit)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	index := slices.IndexFunc(catalog.Versions, func(v store.TerraformProxyVersion) bool { return v.Version == version })
	if index < 0 {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	listed := catalog.Versions[index]
	platform := store.TerraformProxyPlatform{OS: os, Arch: arch}
	if role != tfprovider.RoleZip {
		platform = listed.Platforms[0]
		if chosen, ok := ctx.Value(terraformProxyPlatformKey{}).(store.TerraformProxyPlatform); ok && slices.Contains(listed.Platforms, chosen) {
			platform = chosen
		}
	}
	descriptionURL := base + platform.OS + "/" + platform.Arch
	var described terraformProviderDescription
	found, failure := t.document(ctx, descriptionURL, &described)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	if !found {
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	}
	if len(described.Keys.GPG) == 0 || len(described.Keys.GPG) > 8 || described.Filename != tfprovider.ZipName(address, version, platform.OS, platform.Arch) {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	urls := map[string]string{}
	for name, ref := range map[string]string{"zip": described.Download, "sums": described.Sums, "signature": described.Signature} {
		resolved, ok := t.resolve(descriptionURL, ref)
		if ref == "" || !ok {
			return store.RetrievalResult{Failure: "upstream_terraform_location_unsupported"}
		}
		urls[name] = resolved
	}
	sumsPath := tfprovider.FilePath(address, version, tfprovider.SumsName(address, version))
	signaturePath := tfprovider.FilePath(address, version, tfprovider.SignatureName(address, version))
	metadata := store.TerraformProviderFile{Namespace: address.Namespace, Type: address.Type, Version: version, File: file, Role: role,
		OS: os, Arch: arch, Protocols: listed.Protocols, Verified: true}
	var body []byte
	var headers http.Header
	switch role {
	case tfprovider.RoleSums:
		if body, headers, failure = t.small(ctx, urls["sums"], terraformProxySmallBytes); failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		signature, _, failure := t.small(ctx, urls["signature"], crypt.MaxOpenPGPSignatureBytes)
		if failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		var ok bool
		if metadata.KeyID, _, ok = verifyTerraformRelease(described, signature, body); !ok {
			return store.RetrievalResult{Failure: "upstream_integrity_failure"}
		}
		sums, err := tfprovider.ParseSums(body)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		metadata.Sums = map[string]string{}
		for name, digest := range sums {
			if zip, _, _, ok := tfprovider.Role(address, version, name); ok && zip == tfprovider.RoleZip && len(metadata.Sums) < 64 {
				metadata.Sums[name] = digest
			}
		}
		if metadata.Sums[described.Filename] != described.Shasum {
			return store.RetrievalResult{Failure: "upstream_integrity_failure"}
		}
	case tfprovider.RoleSignature, tfprovider.RoleKey:
		_, sums, sumsBody, ok := t.cachedSmall(ctx, sumsPath, terraformProxySmallBytes)
		if !ok {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		signature := []byte(nil)
		if role == tfprovider.RoleSignature {
			if signature, headers, failure = t.small(ctx, urls["signature"], crypt.MaxOpenPGPSignatureBytes); failure != "" {
				return store.RetrievalResult{Failure: failure}
			}
			body = signature
		} else {
			var cachedOK bool
			if _, _, signature, cachedOK = t.cachedSmall(ctx, signaturePath, crypt.MaxOpenPGPSignatureBytes); !cachedOK {
				return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
			}
			headers = http.Header{}
		}
		id, armor, verified := verifyTerraformRelease(described, signature, sumsBody)
		if !verified || id != sums.KeyID {
			return store.RetrievalResult{Failure: "upstream_integrity_failure"}
		}
		metadata.KeyID = id
		if role == tfprovider.RoleKey {
			body = []byte(armor)
		}
	case tfprovider.RoleZip:
		_, sums, _, ok := t.cachedSmall(ctx, sumsPath, terraformProxySmallBytes)
		if !ok || sums.Sums[file] == "" || described.Shasum != sums.Sums[file] {
			return store.RetrievalResult{Failure: "upstream_integrity_failure"}
		}
		metadata.KeyID = sums.KeyID
		response, failure := t.get(ctx, urls["zip"])
		if failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return store.RetrievalResult{Failure: "upstream_rejected_request"}
		}
		if response.ContentLength > tfprovider.MaxZipBytes {
			return store.RetrievalResult{Failure: "upstream_archive_budget"}
		}
		result, ok := t.policy(response, lease)
		if !ok {
			return result
		}
		object, failure := t.put(ctx, response.Body, sums.Sums[file], response.ContentLength, tfprovider.MaxZipBytes)
		if failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		opened, err := t.s.Blobs.OpenVerified(ctx, t.i.Tenant, object.Digest, object.Size)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_integrity_failure"}
		}
		metadata.Executable, err = tfprovider.InspectZip(opened, object.Size, address)
		opened.Close()
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_archive_invalid"}
		}
		encoded, err := json.Marshal(metadata, json.Deterministic(true))
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		result.Object, result.MediaType, result.Metadata = &object, store.TerraformProviderMedia(role), encoded
		return result
	}
	response := &http.Response{Header: headers}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	object, failure := t.put(ctx, bytes.NewReader(body), "", int64(len(body)), terraformProxySmallBytes)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	encoded, err := json.Marshal(metadata, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.TerraformProviderMedia(role), encoded
	return result
}
