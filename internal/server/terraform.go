// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/Masterminds/semver/v3"
)

const terraformGrantScope = "terraform-module-download"
const terraformGrantLifetime = 5 * time.Minute

// terraformDiscovery is the host's service discovery document. Modules are
// addressed as HOST/REPOSITORY__NAMESPACE/NAME/SYSTEM. Provider namespaces may
// contain neither underscores nor consecutive dashes, so a repository's name
// is its provider namespace: providers are HOST/REPOSITORY/TYPE.
const terraformDiscovery = `{"modules.v1":"/terraform/_/modules/","providers.v1":"/terraform/_/providers/"}`

// terraformAddressed maps the discovery routes modules/REPO__NS/... and
// providers/REPO/... onto the repository's own v1 routes.
func terraformAddressed(rest string) (string, string, bool) {
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	if parts[0] == "providers" {
		repo := strings.ToLower(parts[1])
		return repo, "v1/providers/" + repo + "/" + parts[2], store.Name.MatchString(repo)
	}
	repo, namespace, ok := strings.Cut(parts[1], "__")
	if parts[0] != "modules" || !ok || !store.Name.MatchString(repo) || namespace == "" {
		return "", "", false
	}
	return repo, "v1/modules/" + namespace + "/" + parts[2], true
}

// terraformModulePath and terraformProviderPath are the paths selectors match:
// modules/NAMESPACE/NAME/SYSTEM/VERSION and providers/TYPE/VERSION, in lower
// case and without a version for a version list (ADR 0253). A provider's
// namespace is the name of the repository or group that is asked, so it says
// nothing about the provider and is left out.
func terraformModulePath(a tfmodule.Address, version string) string {
	return "modules/" + a.Key() + "/" + version
}

func terraformProviderPath(a tfprovider.Address, version string) string {
	return "providers/" + strings.ToLower(a.Type) + "/" + version
}

// terraformRequestPath is the selector path of a request that names one module
// or provider. A search carries none.
func terraformRequestPath(p string) string {
	if a, version, ok := tfmodule.ParseArchivePath(p); ok {
		return terraformModulePath(a, version)
	}
	if a, version, _, ok := tfprovider.ParseFilePath(p); ok {
		return terraformProviderPath(a, version)
	}
	parts := strings.Split(p, "/")
	version := func(at string, valid func(string) bool) (string, bool) {
		if at == "versions" {
			return "", true
		}
		return at, valid(at)
	}
	switch {
	case len(parts) >= 6 && parts[0] == "v1" && parts[1] == "modules":
		a, ok := tfmodule.ParseAddress(parts[2], parts[3], parts[4])
		if v, valid := version(parts[5], tfmodule.ValidVersion); ok && valid {
			return terraformModulePath(a, v)
		}
	case len(parts) >= 5 && parts[0] == "v1" && parts[1] == "providers":
		a, ok := tfprovider.ParseAddress(parts[2], parts[3])
		if v, valid := version(parts[4], tfprovider.ValidVersion); ok && valid {
			return terraformProviderPath(a, v)
		}
	case len(parts) == 5 && parts[0] == "mirror":
		if a, ok := tfprovider.ParseAddress(parts[2], parts[3]); ok {
			return terraformProviderPath(a, "")
		}
	}
	return ""
}

// terraform serves the module registry protocol (modules.v1), a search
// listing, direct archive reads and, for a hosted repository, publication. A
// group serves each module and provider type from the member that owns it; a
// proxy fills from its remote registry (ADR 0102).
func (s *Server) terraform(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if repo.Mode != "hosted" && repo.Mode != "group" && repo.Mode != "proxy" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if repo.Mode == "proxy" && terraformReadOnlyProxy(w, r) {
		return
	}
	if repo.Mode == "group" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "terraform_group_read_only", "A Terraform group is read-only; publish to a hosted member.")
		return
	}
	if repo.Mode == "group" && s.terraformGroupFromProxy(w, r, i, repo, strings.Split(request, "/")) {
		return
	}
	if request == "v1/modules/search" {
		if terraformRead(w, r) {
			s.terraformSearch(w, r, i, repo)
		}
		return
	}
	if rest, ok := strings.CutPrefix(request, "mirror/"); ok {
		s.terraformMirror(w, r, i, repo, strings.Split(rest, "/"))
		return
	}
	if strings.HasPrefix(request, tfmodule.ArchiveDirectory) || strings.HasPrefix(request, tfprovider.Directory) {
		if !terraformRead(w, r) {
			return
		}
		if repo.Mode == "proxy" {
			if _, err := s.terraformProxyDiscover(r.Context(), i, repo, forceRefresh(r)); err != nil {
				respondErr(w, err)
				return
			}
		}
		s.terraformArchive(w, r, i, repo, request)
		return
	}
	parts := strings.Split(request, "/")
	if len(parts) >= 5 && parts[0] == "v1" && parts[1] == "providers" {
		s.terraformProviderRoute(w, r, i, repo, parts[2:])
		return
	}
	if len(parts) < 6 || len(parts) > 7 || parts[0] != "v1" || parts[1] != "modules" {
		respondErr(w, store.ErrNotFound)
		return
	}
	address, ok := tfmodule.ParseAddress(parts[2], parts[3], parts[4])
	if !ok {
		fail(w, 400, "invalid_terraform_address", "Use NAMESPACE/NAME/SYSTEM, for example example/network/aws.")
		return
	}
	switch {
	case len(parts) == 6 && parts[5] == "versions" && repo.Mode == "proxy":
		s.terraformProxyVersions(w, r, i, repo, address)
	case len(parts) == 7 && parts[6] == "download" && repo.Mode == "proxy":
		if tfmodule.ValidVersion(parts[5]) {
			s.terraformProxyDownload(w, r, i, repo, address, parts[5])
		} else {
			respondErr(w, store.ErrNotFound)
		}
	case len(parts) == 6 && parts[5] == "versions":
		if terraformRead(w, r) {
			s.terraformVersions(w, r, i, repo, address)
		}
	case len(parts) == 7 && parts[6] == "download":
		if terraformRead(w, r) {
			s.terraformDownload(w, r, i, repo, address, parts[5])
		}
	case len(parts) == 6 && r.Method == http.MethodPut:
		s.publishTerraformModule(w, r, i, repo, address, parts[5])
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func terraformRead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	fail(w, 405, "method_not_allowed", "Read the registry with GET or HEAD; publish a version with PUT.")
	return false
}

func (s *Server) writeTerraformJSON(w http.ResponseWriter, r *http.Request, value any) {
	body, err := json.Marshal(value, json.Deterministic(true))
	if err == nil && int64(len(body)) > s.NativeMetadataBytes {
		err = store.ErrMetadataLimit
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func terraformNewestFirst(entries []store.TerraformModuleEntry) {
	slices.SortFunc(entries, func(a, b store.TerraformModuleEntry) int {
		left, _ := semver.StrictNewVersion(a.Module.Version)
		right, _ := semver.StrictNewVersion(b.Module.Version)
		return cmp.Or(strings.Compare(a.Module.Address().Key(), b.Module.Address().Key()), right.Compare(left))
	})
}

// terraformModules lists consumable module versions: a hosted repository's
// own, or in a group each module's owner's. A non-nil address restricts the
// listing to that module.
func (s *Server) terraformModules(ctx context.Context, i store.Identity, repo store.Repository, address *tfmodule.Address) ([]store.TerraformModuleEntry, error) {
	if repo.Mode == "group" {
		return s.DB.TerraformGroupModules(ctx, i, repo.Name, address, repo.SourceRevision, s.NativeVersionLimit)
	}
	return s.DB.TerraformModules(ctx, i, repo.Name, address, s.NativeVersionLimit)
}

func (s *Server) terraformVersions(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfmodule.Address) {
	entries, err := s.terraformModules(r.Context(), i, repo, &address)
	if err == nil && len(entries) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	terraformNewestFirst(entries)
	versions := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		versions = append(versions, map[string]string{"version": entry.Module.Version})
	}
	s.writeTerraformJSON(w, r, map[string]any{"modules": []any{map[string]any{"versions": versions}}})
}

// terraformSearch lists the newest current version of each module whose
// address contains the query, in the registry API's listing shape.
func (s *Server) terraformSearch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	query := strings.ToLower(r.URL.Query().Get("q"))
	limit, err := strconv.Atoi(cmp.Or(r.URL.Query().Get("limit"), "15"))
	if err != nil || limit < 1 || limit > 100 || len(query) > 256 {
		fail(w, 400, "invalid_terraform_search", "Use q of at most 256 characters and limit 1–100.")
		return
	}
	entries, err := s.terraformModules(r.Context(), i, repo, nil)
	if err != nil {
		respondErr(w, err)
		return
	}
	terraformNewestFirst(entries)
	modules := []map[string]string{}
	for index, entry := range entries {
		key := entry.Module.Address().Key()
		if index > 0 && entries[index-1].Module.Address().Key() == key || !strings.Contains(key, query) {
			continue
		}
		if len(modules) == limit {
			break
		}
		modules = append(modules, map[string]string{"id": key + "/" + entry.Module.Version, "namespace": entry.Module.Namespace,
			"name": entry.Module.Name, "provider": entry.Module.System, "version": entry.Module.Version,
			"published_at": entry.Created.UTC().Format(time.RFC3339)})
	}
	s.writeTerraformJSON(w, r, map[string]any{"meta": map[string]any{"limit": limit, "current_offset": 0}, "modules": modules})
}

// terraformModule reads one version through the shared resolution path, so
// review, denial, lifecycle and repository grants apply as for downloads.
func (s *Server) terraformModule(ctx context.Context, i store.Identity, repo store.Repository, path string) (resolvedArtifact, store.TerraformModule, error) {
	resolved, err := s.terraformResolve(ctx, i, repo, path)
	if err != nil {
		return resolved, store.TerraformModule{}, err
	}
	module, err := store.ValidateTerraformModuleArtifact(resolved.artifact)
	return resolved, module, err
}

// terraformResolve resolves one stored module archive or provider file. In a
// group the owner's file is admitted again with the group's revision, so
// group and member policy and grants are rechecked on every read, including
// grant redemption.
func (s *Server) terraformResolve(ctx context.Context, i store.Identity, repo store.Repository, path string) (resolvedArtifact, error) {
	if repo.Mode == "group" {
		artifact, source, err := s.DB.TerraformGroupArtifact(ctx, i, repo.Name, path, repo.SourceRevision)
		if errors.Is(err, store.ErrNotFound) {
			if resolved, ok, err := s.terraformGroupProxyFile(ctx, i, repo, path); ok || err != nil {
				return resolved, err
			}
		}
		return resolvedArtifact{artifact: artifact, source: source, groups: []string{repo.Name},
			groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}}, err
	}
	return s.resolve(ctx, i, repo, path, false)
}

func (s *Server) terraformArchive(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	resolved, name, err := s.terraformFile(r.Context(), i, repo, path)
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// terraformProviderRoute serves NAMESPACE/TYPE/versions,
// NAMESPACE/TYPE/VERSION/download/OS/ARCH and PUT NAMESPACE/TYPE/VERSION.
func (s *Server) terraformProviderRoute(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, parts []string) {
	address, ok := tfprovider.ParseAddress(parts[0], parts[1])
	if !ok || address.Namespace != repo.Name {
		fail(w, 400, "invalid_terraform_address", "Use REPOSITORY/TYPE: a repository's name is its provider namespace, for example "+repo.Name+"/widget.")
		return
	}
	switch {
	case len(parts) == 3 && parts[2] == "versions" && repo.Mode == "proxy":
		s.terraformProxyProviderVersionList(w, r, i, repo, address)
	case len(parts) == 6 && parts[3] == "download" && repo.Mode == "proxy":
		s.terraformProxyProviderDownload(w, r, i, repo, address, parts[2], parts[4], parts[5])
	case len(parts) == 3 && parts[2] == "versions":
		if terraformRead(w, r) {
			s.terraformProviderVersionList(w, r, i, repo, address)
		}
	case len(parts) == 6 && parts[3] == "download":
		if terraformRead(w, r) {
			s.terraformProviderDownload(w, r, i, repo, address, parts[2], parts[4], parts[5])
		}
	case len(parts) == 3 && r.Method == http.MethodPut:
		s.publishTerraformProvider(w, r, i, repo, address, parts[2])
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// terraformDownload answers the registry download request. Stock clients
// fetch the archive without registry credentials, so the location is a
// short-lived grant sealed to this credential, repository, path and digest.
func (s *Server) terraformDownload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfmodule.Address, version string) {
	if !tfmodule.ValidVersion(version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	path := tfmodule.ArchivePath(address, version)
	// Through a group, the grant names the group, so the group's policy
	// applies again when it is redeemed.
	source := repo
	if via, ok := r.Context().Value(terraformGroupVia{}).(store.Repository); ok {
		source = via
	}
	resolved, module, err := s.terraformModule(r.Context(), i, source, path)
	if err != nil {
		respondErr(w, err)
		return
	}
	grant, err := s.PaginationKey.SealGrant(terraformGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, source.Name, path,
		resolved.artifact.Digest}, time.Now().Add(terraformGrantLifetime))
	if err != nil {
		fail(w, 503, "terraform_grant_unavailable", "Configure the shared pagination key so download grants can be issued.")
		return
	}
	location := s.url("/terraform/_grant/" + grant + "/" + module.Name + "-" + module.Version + ".tar.gz")
	if module.Dir != "" {
		// A module from a git archive lies in a directory of it.
		location += "//" + module.Dir
	}
	w.Header().Set("X-Terraform-Get", location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// serveTerraformGrant redeems a download grant. The sealed identity is
// checked again by every store read, so revocation, current denial,
// lifecycle and grants apply at redemption, and the digest must still match.
func (s *Server) serveTerraformGrant(w http.ResponseWriter, r *http.Request, rest string) {
	token, _, ok := strings.Cut(rest, "/")
	if !terraformRead(w, r) {
		return
	}
	fields, err := s.PaginationKey.OpenGrant(terraformGrantScope, token, time.Now())
	if !ok || err != nil || len(fields) != 7 {
		fail(w, 404, "not_found", "Request a new download location from the registry.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3], Path: terraformRequestPath(fields[5])}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved, _, err := s.terraformFile(r.Context(), i, repo, fields[5])
	if err == nil && resolved.artifact.Digest != fields[6] {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.serveResolvedArtifact(w, r, i, resolved)
}

// publishTerraformModule stores a gzip-compressed tar module archive. Bytes
// are staged and synced before inspection; the reference commits through the
// mutation journal, and a published version never changes.
func (s *Server) publishTerraformModule(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfmodule.Address, version string) {
	if !tfmodule.ValidVersion(version) {
		fail(w, 400, "invalid_terraform_version", "Publish a strict SemVer 2 version such as 1.2.0, without a leading v.")
		return
	}
	if r.ContentLength > tfmodule.MaxArchiveBytes {
		fail(w, 413, "terraform_archive_budget", "Reduce the module archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, tfmodule.MaxArchiveBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "terraform_archive_budget", "Reduce the module archive within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	root, err := tfmodule.Inspect(ctx, file, object.Size)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if errors.Is(err, tfmodule.ErrModule) {
		fail(w, 422, "invalid_terraform_module", "Publish a bounded .tar.gz with .tf or .tf.json files at its root, regular files only and contained, distinct names.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	encoded, err := json.Marshal(store.TerraformModule{Namespace: address.Namespace, Name: address.Name, System: address.System,
		Version: version, RootFiles: root, Validated: true}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	path := tfmodule.ArchivePath(address, version)
	if err := s.DB.PublishTerraformModule(ctx, i, repo.Name, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size,
		MediaType: store.TerraformModuleMedia, Metadata: encoded}); err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"path": path, "digest": object.Digest, "size": object.Size})
}

// terraformGroupVia carries the group a proxy member answers a request
// through.
type terraformGroupVia struct{}

// terraformGroupFromProxy answers a group's version list or download request
// for a module or provider that no hosted member owns from the first proxy
// member whose remote lists it, through the group. A provider keeps the
// proxy's own namespace, which is its remote's. It reports whether it
// answered.
func (s *Server) terraformGroupFromProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, parts []string) bool {
	var module *tfmodule.Address
	var kind string
	switch {
	case (len(parts) == 6 || len(parts) == 7) && parts[0] == "v1" && parts[1] == "modules":
		address, ok := tfmodule.ParseAddress(parts[2], parts[3], parts[4])
		if !ok {
			return false
		}
		module = &address
	case (len(parts) == 5 || len(parts) == 8) && parts[0] == "v1" && parts[1] == "providers":
		address, ok := tfprovider.ParseAddress(parts[2], parts[3])
		if !ok || address.Namespace != group.Name {
			return false
		}
		kind = address.Type
	default:
		return false
	}
	ctx, force := r.Context(), forceRefresh(r)
	owned, proxies, err := s.DB.TerraformGroupRoute(ctx, i, group.Name, module, kind, group.SourceRevision)
	if err != nil {
		respondErr(w, err)
		return true
	}
	if owned {
		return false
	}
	via := r.WithContext(context.WithValue(ctx, terraformGroupVia{}, group))
	for _, proxy := range proxies {
		if module != nil {
			listed, err := s.terraformProxyModuleVersions(ctx, i, proxy, *module, force, false)
			if errors.Is(err, store.ErrNotFound) || err == nil && len(listed) == 0 {
				continue
			}
			if err != nil {
				respondErr(w, err)
				return true
			}
			switch {
			case len(parts) == 6 && parts[5] == "versions":
				s.terraformProxyVersions(w, via, i, proxy, *module)
			case len(parts) == 7 && parts[6] == "download" && tfmodule.ValidVersion(parts[5]):
				s.terraformProxyDownload(w, via, i, proxy, *module, parts[5])
			default:
				return false
			}
			return true
		}
		remote, ok := tfprovider.ParseAddress(proxy.Name, kind)
		if !ok {
			continue
		}
		listed, err := s.terraformProxyProviderVersions(ctx, i, proxy, remote, force, false)
		if errors.Is(err, store.ErrNotFound) || err == nil && len(listed) == 0 {
			continue
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		rest := parts[4:]
		switch {
		case len(rest) == 1 && rest[0] == "versions":
			s.terraformProxyProviderVersionList(w, via, i, proxy, remote)
		case len(rest) == 4 && rest[1] == "download":
			s.terraformProxyProviderDownload(w, via, i, proxy, remote, rest[0], rest[2], rest[3])
		default:
			return false
		}
		return true
	}
	return false
}

// terraformGroupProxyFile resolves a module archive or provider file of a
// group that no hosted member owns from a proxy member, under the group's
// policy as well as the proxy's. A provider file sits in its proxy's own
// namespace. ok is false when no proxy member serves it.
func (s *Server) terraformGroupProxyFile(ctx context.Context, i store.Identity, group store.Repository, path string) (resolvedArtifact, bool, error) {
	var module *tfmodule.Address
	var kind, namespace string
	if address, _, ok := tfmodule.ParseArchivePath(path); ok {
		module = &address
	} else if address, _, _, ok := tfprovider.ParseFilePath(path); ok {
		kind, namespace = address.Type, address.Namespace
	} else {
		return resolvedArtifact{}, false, nil
	}
	owned, proxies, err := s.DB.TerraformGroupRoute(ctx, i, group.Name, module, kind, group.SourceRevision)
	if err != nil || owned {
		return resolvedArtifact{}, false, err
	}
	for _, proxy := range proxies {
		if module == nil && !strings.EqualFold(proxy.Name, namespace) {
			continue
		}
		if _, err := s.terraformProxyDiscover(ctx, i, proxy, false); err != nil {
			return resolvedArtifact{}, true, err
		}
		resolved, err := s.resolve(ctx, i, proxy, path, false)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return resolved, true, err
		}
		resolved.groups = append(resolved.groups, group.Name)
		if resolved.groupRevisions == nil {
			resolved.groupRevisions = map[string]int64{}
		}
		resolved.groupRevisions[group.Name] = group.SourceRevision
		// The group's policy applies at once, as for a hosted owner's file.
		if _, err := s.guardResolved(ctx, i, resolved); err != nil {
			return resolved, true, err
		}
		return resolved, true, nil
	}
	return resolvedArtifact{}, false, nil
}
