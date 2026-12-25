// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/luarock"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	luaRocksAPIVersion    = "1"
	luaRocksUploadTimeout = 10 * time.Minute
	luaRocksFormParts     = 8
)

// luaRocksProtocolResponse marks a LuaRocks request, whose upload API reports
// errors as {"errors":[message]}.
type luaRocksProtocolResponse struct{ http.ResponseWriter }

func (w luaRocksProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w luaRocksProtocolResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

var luaRocksToolVersion = regexp.MustCompile(`^[0-9]{1,4}(?:\.[0-9]{1,4}){0,3}$`)

// luaRocksAPIKey returns the credential in /luarocks/REPO/api/1/KEY/..., the
// only place the stock upload client sends it.
func luaRocksAPIKey(parts []string) (string, bool) {
	if len(parts) != 3 || parts[0] != "luarocks" || !store.Name.MatchString(parts[1]) {
		return "", false
	}
	rest, ok := strings.CutPrefix(parts[2], "api/"+luaRocksAPIVersion+"/")
	key, _, found := strings.Cut(rest, "/")
	if !ok || !found || key == "" {
		return "", false
	}
	return key, true
}

// serveLuaRocksToolVersion answers the unauthenticated version probe the
// upload client sends before any keyed call.
func serveLuaRocksToolVersion(w http.ResponseWriter, r *http.Request) {
	current := r.URL.Query().Get("current")
	if !luaRocksToolVersion.MatchString(current) {
		current = "3.0.0"
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": current, "force_update": false})
}

// luaRocks serves a hosted LuaRocks repository at /luarocks/REPOSITORY: the
// Lua manifest, rockspecs and source rocks for luarocks install and search,
// and the upload API used by luarocks upload.
//
// A group (ADR 0105) serves each rock name from the member that owns it, and
// a proxy (ADR 0106) serves a remote server's verified rocks; both refuse the
// upload API.
func (s *Server) luaRocks(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode != "hosted" && repo.Mode != "group" && repo.Mode != "proxy" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if rest, ok := strings.CutPrefix(p, "api/"+luaRocksAPIVersion+"/"); ok {
		if repo.Mode != "hosted" {
			fail(w, 405, "read_only_repository", "A LuaRocks group or proxy is read-only; upload to a hosted repository.")
			return
		}
		_, method, _ := strings.Cut(rest, "/")
		s.luaRocksAPI(w, r, i, repo, method)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the repository with GET; publish with luarocks upload.")
		return
	}
	switch {
	case p == "manifest" || strings.HasPrefix(p, "manifest-5.") && luaRocksToolVersion.MatchString(strings.TrimPrefix(p, "manifest-")):
		s.luaRocksManifest(w, r, i, repo)
	default:
		file, signature := strings.CutSuffix(p, store.LuaRockSignatureSuffix)
		if _, _, _, ok := luarock.ParseFileName(file); !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		resolved, err := s.luaRocksFile(r, i, repo, p)
		if err == nil && signature {
			err = s.luaRocksSignatureBinds(r, i, repo, file, resolved)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	}
}

// luaRocksFile reads one rockspec, rock or signature as the repository's
// mode serves it: hosted, from the member that owns its rock name, or
// filled through a proxy.
func (s *Server) luaRocksFile(r *http.Request, i store.Identity, repo store.Repository, p string) (resolvedArtifact, error) {
	var resolved resolvedArtifact
	var err error
	switch repo.Mode {
	case "group":
		resolved.artifact, resolved.source, err = s.DB.LuaRocksGroupArtifact(r.Context(), i, repo.Name, p, repo.SourceRevision)
		resolved.groups, resolved.groupRevisions = []string{repo.Name}, map[string]int64{repo.Name: repo.SourceRevision}
		if errors.Is(err, store.ErrNotFound) {
			if fromProxy, ok, proxyErr := s.luaRocksGroupProxyFile(r.Context(), i, repo, p, forceRefresh(r)); ok || proxyErr != nil {
				resolved, err = fromProxy, proxyErr
			}
		}
	case "proxy":
		resolved, err = s.luaRocksProxyFile(r.Context(), i, repo, p, forceRefresh(r))
	default:
		resolved, err = s.resolve(r.Context(), i, repo, p, false)
	}
	if err == nil && (resolved.artifact.Path != p || !store.ValidLuaRocksFile(resolved.artifact)) {
		err = store.ErrConflict
	}
	return resolved, err
}

// luaRocksSignatureBinds lets a signature be served only while the file it
// signs is served, from the same repository, with the bytes it signs (ADR
// 0209): luarocks install --verify fetches FILE.asc after FILE.
func (s *Server) luaRocksSignatureBinds(r *http.Request, i store.Identity, repo store.Repository, file string, signature resolvedArtifact) error {
	sig, err := store.ValidateLuaRockSignatureArtifact(signature.artifact)
	if err != nil {
		return err
	}
	signed, err := s.luaRocksFile(r, i, repo, file)
	if err != nil {
		return err
	}
	if signed.source.Name != signature.source.Name || sig.Signs != signed.artifact.Digest {
		return store.ErrNotFound
	}
	return nil
}

// luaRocksSignatureAction says what a refused signature needs.
const luaRocksSignatureAction = "Upload the detached signature luarocks upload --sign makes (gpg --armor --detach-sign) over this exact file, with an RSA or Ed25519 key and a SHA-2 digest."

// luaRocksSignatureCovers checks that a detached signature names the stored
// bytes of the file it signs, and returns the key ID it names.
func (s *Server) luaRocksSignatureCovers(ctx context.Context, tenant string, signature []byte, digest string, size int64) (string, error) {
	file, err := s.Blobs.OpenVerified(ctx, tenant, digest, size)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return crypt.OpenPGPDetachedSignatureCovers(signature, file)
}

// luaRocksManifest renders the manifest from current, consumable files, so
// review, denial and lifecycle apply to install and search alike. A version is
// listed only while both its rockspec and its source rock are consumable: a
// rockspec alone would send clients to fetch sources from outside cratectl.
// Its consumable binary rocks are listed with it, and luarocks installs the
// one for its platform instead of building. The manifest carries no
// validators; clients refetch it. A group's manifest lists each rock name
// only from its owning member.
func (s *Server) luaRocksManifest(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	rocks := map[string]map[string][]string{}
	add := func(name, version string, arches []string) {
		if rocks[name] == nil {
			rocks[name] = map[string][]string{}
		}
		rocks[name][version] = arches
	}
	if repo.Mode == "proxy" {
		visible, err := s.luaRocksProxyRocks(r.Context(), i, repo, forceRefresh(r))
		if err != nil {
			respondErr(w, err)
			return
		}
		for name, versions := range visible {
			for version, arches := range versions {
				add(name, version, arches)
			}
		}
	} else {
		var entries []store.LuaRockEntry
		var err error
		if repo.Mode == "group" {
			entries, err = s.DB.LuaRocksGroup(r.Context(), i, repo.Name, repo.SourceRevision, s.NativeVersionLimit)
			if err == nil {
				err = s.luaRocksGroupProxyRocks(r, i, repo, add)
			}
		} else {
			entries, err = s.DB.LuaRocks(r.Context(), i, repo.Name, s.NativeVersionLimit)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		for key, arches := range luaRocksArches(entries) {
			if arches[luarock.ArchRockspec] && arches[luarock.ArchSource] {
				add(key[0], key[1], luaRocksListedArches(arches))
			}
		}
	}
	text, err := luarock.Manifest(rocks)
	if err == nil && int64(len(text)) > s.NativeMetadataBytes {
		err = store.ErrMetadataLimit
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/x-lua; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, text)
	}
}

// luaRocksArches groups files by rock name and version.
// luaRocksListedArches orders a listed version's arches for its manifest
// entry: rockspec, source rock, then binary rocks by name.
func luaRocksListedArches(arches map[string]bool) []string {
	listed := []string{luarock.ArchRockspec, luarock.ArchSource}
	var binaries []string
	for arch := range arches {
		if luarock.ValidBinaryArch(arch) {
			binaries = append(binaries, arch)
		}
	}
	slices.Sort(binaries)
	return append(listed, binaries...)
}

func luaRocksArches(entries []store.LuaRockEntry) map[[2]string]map[string]bool {
	present := map[[2]string]map[string]bool{}
	for _, entry := range entries {
		key := [2]string{entry.Rock.Package, entry.Rock.Version}
		if present[key] == nil {
			present[key] = map[string]bool{}
		}
		present[key][entry.Rock.Arch] = true
	}
	return present
}

// luaRocksVersionID names a rock version in the two-step upload without
// server-side state: the first six bytes of SHA-256(name@version).
func luaRocksVersionID(name, version string) int64 {
	digest := crypt.Digest([]byte(name + "@" + version))
	id, _ := strconv.ParseInt(digest[:12], 16, 64)
	return id
}

func (s *Server) luaRocksAPI(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, method string) {
	if !i.CanWrite() {
		fail(w, 403, "forbidden", "Invalid key: a repository writer or administrator token is required to upload rocks.")
		return
	}
	if err := s.DB.AuthorizeWrite(r.Context(), i, repo.Name); err != nil {
		respondErr(w, err)
		return
	}
	base := "/luarocks/" + repo.Name
	switch {
	case method == "status" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"user_id": i.Actor})
	case method == "check_rockspec" && r.Method == http.MethodGet:
		name, version := strings.ToLower(r.URL.Query().Get("package")), r.URL.Query().Get("version")
		if !luarock.ValidName(name) || !luarock.ValidVersion(version) {
			fail(w, 400, "invalid_rockspec", "Name a valid package and version-revision such as 1.0-1.")
			return
		}
		out := map[string]any{}
		_, err := s.DB.ArtifactForPublication(r.Context(), i, repo.Name, luarock.FileName(name, version, luarock.ArchRockspec))
		switch {
		case err == nil:
			out["module"] = map[string]any{"name": name}
			out["version"] = map[string]any{"id": luaRocksVersionID(name, version), "version": version}
		case !errors.Is(err, store.ErrNotFound):
			respondErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	case method == "upload" && r.Method == http.MethodPost:
		var body, signature []byte
		if err := s.luaRocksForm(w, r, "rockspec_file", map[string]func(io.Reader, string) error{
			"rockspec_file": luaRocksFormBytes(&body, luarock.MaxRockspecBytes),
			"rockspec_sig":  luaRocksFormBytes(&signature, crypt.MaxOpenPGPSignatureBytes),
		}); err != nil {
			s.luaRocksFormError(w, err)
			return
		}
		spec, err := luarock.ParseRockspec(body)
		if err != nil {
			fail(w, 422, "invalid_rockspec", "Upload a rockspec whose package and version are literal top-level assignments such as version = \"1.0-1\".")
			return
		}
		name := luarock.FileName(spec.Package, spec.Version, luarock.ArchRockspec)
		if !s.luaRocksPublish(w, r, i, repo, name, spec, luarock.ArchRockspec, bytes.NewReader(body), int64(len(body)), "", signature) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"is_new": true, "manifests": []string{"root"},
			"module_url": s.url(base + "/" + name), "version": map[string]any{"id": luaRocksVersionID(spec.Package, spec.Version)}})
	case strings.HasPrefix(method, "upload_rock/") && r.Method == http.MethodPost:
		s.luaRocksUploadRock(w, r, i, repo, base, strings.TrimPrefix(method, "upload_rock/"))
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// luaRocksFormBytes reads one bounded file field of a multipart upload into
// memory; rockspecs and signatures are small.
func luaRocksFormBytes(body *[]byte, limit int) func(io.Reader, string) error {
	return func(part io.Reader, _ string) error {
		var err error
		*body, err = io.ReadAll(io.LimitReader(part, int64(limit)+1))
		if err == nil && len(*body) > limit {
			err = store.ErrMetadataLimit
		}
		return err
	}
}

var errLuaRocksForm = errors.New("invalid luarocks upload form")

// luaRocksForm reads the fields of a luarocks upload form, each at most
// once and in whatever order the client sent them, and requires one of
// them. Other parts are discarded within a bound.
func (s *Server) luaRocksForm(w http.ResponseWriter, r *http.Request, required string, fields map[string]func(part io.Reader, file string) error) error {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" {
		return errLuaRocksForm
	}
	r.Body = http.MaxBytesReader(w, r.Body, luarock.MaxRockBytes+1<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		return errLuaRocksForm
	}
	seen := map[string]bool{}
	for parts := 0; ; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || parts == luaRocksFormParts {
			return errLuaRocksForm
		}
		read := fields[part.FormName()]
		if read == nil || seen[part.FormName()] {
			if _, err := io.Copy(io.Discard, io.LimitReader(part, 64<<10)); err != nil {
				return errLuaRocksForm
			}
			continue
		}
		seen[part.FormName()] = true
		if err := read(part, part.FileName()); err != nil {
			return err
		}
	}
	if !seen[required] {
		return errLuaRocksForm
	}
	return nil
}

func (s *Server) luaRocksFormError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge), errors.Is(err, store.ErrMetadataLimit), errors.Is(err, blob.ErrLimit):
		fail(w, 413, "luarocks_upload_budget", "Reduce the rockspec, rock or signature within the upload limit.")
	case errors.Is(err, errLuaRocksForm):
		fail(w, 400, "invalid_luarocks_upload", "Upload the file as a multipart/form-data field, as luarocks upload does.")
	default:
		respondErr(w, err)
	}
}

// luaRocksUploadRock stores the source rock, or a binary rock named by the
// uploaded file's NAME-VERSION.ARCH.rock, for a version whose rockspec is
// already published. The rock must carry exactly that rockspec at its root.
func (s *Server) luaRocksUploadRock(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), luaRocksUploadTimeout)
	defer cancel()
	var object blob.Object
	var uploaded string
	var signature []byte
	err := s.luaRocksForm(w, r, "rock_file", map[string]func(io.Reader, string) error{
		"rock_file": func(part io.Reader, file string) error {
			uploaded = file
			var err error
			object, err = s.Blobs.Put(ctx, i.Tenant, io.LimitReader(part, luarock.MaxRockBytes+1), "", -1)
			if err == nil && object.Size > luarock.MaxRockBytes {
				err = blob.ErrLimit
			}
			return err
		},
		"rock_sig": luaRocksFormBytes(&signature, crypt.MaxOpenPGPSignatureBytes),
	})
	if err != nil {
		s.luaRocksFormError(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	defer file.Close()
	name, version, rockspec, ok := s.luaRocksSourceIdentity(ctx, i, repo, file, object.Size, id)
	// luarocks upload names the source rock it packed; a binary rock keeps
	// the name luarocks pack gave it, whose version must be the rock's.
	arch := luarock.ArchSource
	if named, namedVersion, namedArch, parsed := luarock.ParseFileName(path.Base(uploaded)); ok && parsed && namedArch != luarock.ArchRockspec {
		ok, arch = named == name && namedVersion == version, namedArch
	}
	if !ok {
		fail(w, 422, "invalid_source_rock", "Upload a .src.rock, or a binary NAME-VERSION.ARCH.rock, zip of regular files that holds exactly the published rockspec of this version at its root.")
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		respondErr(w, err)
		return
	}
	spec := luarock.Rockspec{Package: name, Version: version}
	if !s.luaRocksPublish(w, r, i, repo, luarock.FileName(name, version, arch), spec, arch, file, object.Size, rockspec.Digest, signature) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"module_url": s.url(base + "/" + luarock.FileName(name, version, arch))})
}

// luaRocksSourceIdentity finds which published version a source rock belongs
// to: the version ID must name a rockspec that the rock carries unchanged.
func (s *Server) luaRocksSourceIdentity(ctx context.Context, i store.Identity, repo store.Repository, file io.ReaderAt, size int64, id string) (string, string, store.Artifact, bool) {
	archive, err := luarock.RootRockspecs(file, size)
	if err != nil {
		return "", "", store.Artifact{}, false
	}
	for _, entry := range archive {
		name, version, arch, ok := luarock.ParseFileName(entry)
		if !ok || arch != luarock.ArchRockspec || strconv.FormatInt(luaRocksVersionID(name, version), 10) != id {
			continue
		}
		rockspec, err := s.DB.ArtifactForPublication(ctx, i, repo.Name, entry)
		if err != nil {
			return "", "", store.Artifact{}, false
		}
		body, err := s.readSmallArtifact(ctx, i.Tenant, rockspec, luarock.MaxRockspecBytes)
		if err != nil || luarock.InspectSourceRock(file, size, name, version, body) != nil {
			return "", "", store.Artifact{}, false
		}
		return name, version, rockspec, true
	}
	return "", "", store.Artifact{}, false
}

// luaRocksPublish stores and publishes one rockspec or rock, with the
// detached signature uploaded beside it if any. A signature must name the
// file's bytes, or neither is published.
func (s *Server) luaRocksPublish(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, file string, spec luarock.Rockspec,
	arch string, body io.Reader, size int64, rockspecDigest string, signature []byte) bool {
	object, err := s.Blobs.Put(r.Context(), i.Tenant, body, "", size)
	if err != nil {
		respondErr(w, err)
		return false
	}
	var signed *store.Artifact
	if signature != nil {
		keyID, err := s.luaRocksSignatureCovers(r.Context(), i.Tenant, signature, object.Digest, object.Size)
		if errors.Is(err, crypt.ErrOpenPGP) {
			fail(w, 422, "invalid_luarocks_signature", luaRocksSignatureAction)
			return false
		}
		var stored blob.Object
		if err == nil {
			stored, err = s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(signature), "", int64(len(signature)))
		}
		var metadata []byte
		if err == nil {
			metadata, err = json.Marshal(store.LuaRockSignature{Package: spec.Package, Version: spec.Version, Arch: arch, Signs: object.Digest, KeyID: keyID, Validated: true}, json.Deterministic(true))
		}
		if err != nil {
			respondErr(w, err)
			return false
		}
		signed = &store.Artifact{Path: file + store.LuaRockSignatureSuffix, Digest: stored.Digest, Size: stored.Size, MediaType: store.LuaRockSignatureMedia, Metadata: metadata}
	}
	metadata, err := json.Marshal(store.LuaRock{Package: spec.Package, Version: spec.Version, Arch: arch, Validated: true}, json.Deterministic(true))
	if err == nil {
		media := store.LuaSourceRockMedia
		if arch == luarock.ArchRockspec {
			media = store.LuaRockspecMedia
		}
		err = s.DB.PublishLuaRock(r.Context(), i, repo.Name, store.Artifact{Path: file, Digest: object.Digest, Size: object.Size, MediaType: media, Metadata: metadata}, rockspecDigest, signed)
	}
	if err != nil {
		respondErr(w, err)
		return false
	}
	return true
}

// luaRocksGroupVia carries the group a proxy member answers a request
// through, so the group's review applies to what the proxy lists.
type luaRocksGroupVia struct{}

// luaRocksGroupProxyRocks adds to a group's manifest the versions its proxy
// members offer of names that no hosted member owns and the namespace owners
// leave to that proxy, each name from the first proxy member listing it
// (ADR 0105). luarocks reads only names the manifest lists.
func (s *Server) luaRocksGroupProxyRocks(r *http.Request, i store.Identity, group store.Repository, add func(name, version string, arches []string)) error {
	ctx := r.Context()
	names, err := s.DB.LuaRocksGroupIndex(ctx, i, group.Name, group.SourceRevision, s.NativeVersionLimit)
	if err != nil || len(names.Proxies) == 0 {
		return err
	}
	via := context.WithValue(ctx, luaRocksGroupVia{}, group)
	claimed := map[string]bool{}
	for _, proxy := range names.Proxies {
		visible, err := s.luaRocksProxyRocks(via, i, proxy, forceRefresh(r))
		if err != nil {
			return err
		}
		taken := map[string]bool{}
		for name, versions := range visible {
			if claimed[name] || !names.ProxyMayServe(proxy.Name, name) {
				continue
			}
			taken[name] = true
			for version, arches := range versions {
				add(name, version, arches)
			}
		}
		for name := range taken {
			claimed[name] = true
		}
	}
	return nil
}

// luaRocksGroupProxyFile reads a rockspec, rock or signature of a group
// whose rock name no hosted member owns from the first proxy member that
// serves it, under the group's policy as well as the proxy's. ok is false when no
// proxy member serves it.
func (s *Server) luaRocksGroupProxyFile(ctx context.Context, i store.Identity, group store.Repository, p string, force bool) (resolvedArtifact, bool, error) {
	name, _, _, ok := luarock.ParseFileName(strings.TrimSuffix(p, store.LuaRockSignatureSuffix))
	if !ok {
		return resolvedArtifact{}, false, nil
	}
	owned, proxies, err := s.DB.LuaRocksGroupRoute(ctx, i, group.Name, name, group.SourceRevision)
	if errors.Is(err, store.ErrNotFound) || err == nil && owned {
		return resolvedArtifact{}, false, nil
	}
	if err != nil {
		return resolvedArtifact{}, true, err
	}
	for _, proxy := range proxies {
		resolved, err := s.luaRocksProxyFile(ctx, i, proxy, p, force)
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
		return resolved, true, nil
	}
	return resolvedArtifact{}, false, nil
}
