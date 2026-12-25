// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/composer"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/ziparchive"
)

type composerVersion struct {
	composer.Package
	Normalized string       `json:"version_normalized"`
	Dist       composerDist `json:"dist"`
}

type composerDist struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference"`
	SHA1      string `json:"shasum"`
	// Composer ignores this one. A proxy that reads the repository needs it.
	SHA256 string `json:"sha256,omitempty"`
}

// composerRequestPath is the path selectors match for a request that names one
// package: VENDOR/NAME/ for its metadata and VENDOR/NAME/VERSION for an
// archive (ADR 0253). Search and the package list carry none.
func composerRequestPath(p string) string {
	if p == "packages.json" {
		return store.ServiceDocument
	}
	if coordinate, ok := composer.ParseDistribution(p); ok {
		return coordinate.Name + "/" + coordinate.Version
	}
	name, metadata := strings.CutPrefix(p, "p2/")
	name, suffix := strings.CutSuffix(name, ".json")
	name = strings.TrimSuffix(name, "~dev")
	if !metadata || !suffix || !composer.ValidName(name) {
		return ""
	}
	return name + "/"
}

func (s *Server) composer(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if request == "search.json" || request == "list.json" {
		s.serveComposerSearch(w, r, i, repo, request == "list.json")
		return
	}
	if coordinate, ok := composer.ParseDistribution(request); ok {
		if r.Method == http.MethodPut {
			s.publishComposer(w, r, i, repo.Name, coordinate)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if repo.Mode == "group" {
				s.serveComposerGroup(w, r, i, repo, coordinate)
				return
			}
			if repo.Mode == "proxy" {
				s.serveComposerProxy(w, r, i, repo, coordinate)
				return
			}
			s.serveArtifact(w, r, i, repo, coordinate.Path())
			return
		}
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish a Composer ZIP with PUT or consume it with GET or HEAD.")
		return
	}

	name, metadata := strings.CutPrefix(request, "p2/")
	name, suffix := strings.CutSuffix(name, ".json")
	name, development := strings.CutSuffix(name, "~dev")
	if request != "packages.json" && !(metadata && suffix && composer.ValidName(name)) {
		respondErr(w, store.ErrNotFound)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read Composer repository metadata with GET or HEAD.")
		return
	}
	base := "/composer/" + repo.Name + "/"
	response := struct {
		Packages    map[string][]composerVersion `json:"packages"`
		MetadataURL string                       `json:"metadata-url,omitempty"`
		Search      string                       `json:"search,omitempty"`
		List        string                       `json:"list,omitempty"`
	}{Packages: map[string][]composerVersion{}}
	if request == "packages.json" {
		response.MetadataURL = base + "p2/%package%.json"
		if repo.Mode == "hosted" || repo.Mode == "group" || repo.Mode == "proxy" {
			response.Search = base + "search.json?q=%query%&type=%type%"
			response.List = base + "list.json"
		}
	} else if repo.Mode == "proxy" {
		rows, err := s.composerProxyVersions(r, i, repo, base, name, development)
		if err != nil {
			respondErr(w, err)
			return
		}
		response.Packages[name] = rows
	} else {
		versions, err := s.DB.ComposerVersions(r.Context(), i, repo.Name, name, development, repo.SourceRevision, s.NativeVersionLimit, s.NativeMetadataBytes)
		if repo.Mode == "group" && errors.Is(err, store.ErrNotFound) {
			// No hosted member owns the package: the first proxy member whose
			// remote lists it answers, with distributions pinned through the group.
			rows, found, err := s.composerGroupProxyVersions(r, i, repo, base, name, development)
			if err != nil {
				respondErr(w, err)
				return
			}
			if found {
				response.Packages[name] = rows
				data, err := json.Marshal(response)
				if err == nil && int64(len(data)) > s.NativeMetadataBytes {
					err = store.ErrMetadataLimit
				}
				if err != nil {
					respondErr(w, err)
					return
				}
				serveComposerJSON(w, r, data)
				return
			}
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		rows := make([]composerVersion, 0, len(versions))
		for _, version := range versions {
			p := version.Metadata.Package
			url := s.PublicURL + base + version.Path
			if repo.Mode == "group" {
				url += "?sha256=" + version.Digest
			}
			coordinate := composer.Coordinate{Name: p.Name, Version: p.Version}
			rows = append(rows, composerVersion{Package: p, Normalized: coordinate.NormalizedVersion(), Dist: composerDist{
				Type: "zip", URL: url, Reference: version.Digest, SHA1: version.Metadata.SHA1, SHA256: version.Digest,
			}})
		}
		response.Packages[name] = rows
	}
	data, err := json.Marshal(response)
	if err != nil {
		respondErr(w, err)
		return
	}
	if int64(len(data)) > s.NativeMetadataBytes {
		respondErr(w, store.ErrMetadataLimit)
		return
	}
	serveComposerJSON(w, r, data)
}

func serveComposerJSON(w http.ResponseWriter, r *http.Request, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(data)+`"`)
	http.ServeContent(w, r, "composer.json", time.Time{}, bytes.NewReader(data))
}

func (s *Server) serveComposerGroup(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, coordinate composer.Coordinate) {
	digest, firstFetch, ok := composerLocator(coordinate, r.URL.RawQuery)
	if !ok {
		fail(w, 400, "composer_group_digest_required", "Use the group distribution URL advertised in the Composer package metadata.")
		return
	}
	// Hosted members pin every distribution by its SHA-256; only a proxy
	// member's distribution can carry a first-fetch pin.
	err := store.ErrNotFound
	var artifact store.Artifact
	var source store.Repository
	if !firstFetch {
		artifact, source, err = s.DB.ComposerGroupArtifact(r.Context(), i, group.Name, coordinate.Path(), digest, group.SourceRevision)
	}
	if errors.Is(err, store.ErrNotFound) {
		if resolved, ok, err := s.composerGroupProxyArchive(r, i, group, coordinate, digest, firstFetch); ok || err != nil {
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolved)
			return
		}
	}
	if errors.Is(err, store.ErrConflict) {
		fail(w, 409, "composer_distribution_changed", "Read current Composer metadata and review the selected distribution before changing the lockfile.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
		groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
}

func (s *Server) publishComposer(w http.ResponseWriter, r *http.Request, i store.Identity, repo string, coordinate composer.Coordinate) {
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if r.ContentLength > composer.UploadBytes {
		fail(w, 413, "composer_archive_budget", "Reduce the Composer ZIP within the upload limit.")
		return
	}
	checksum := crypt.CompatibilityHash("sha1")
	body := io.TeeReader(http.MaxBytesReader(w, r.Body, composer.UploadBytes), checksum)
	object, err := s.Blobs.Put(ctx, i.Tenant, body, "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "composer_archive_budget", "Reduce the Composer ZIP within the upload limit.")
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
	packageMetadata, err := composer.Inspect(ctx, file, object.Size, coordinate)
	file.Close()
	if errors.Is(err, composer.ErrPackage) || errors.Is(err, ziparchive.ErrArchive) {
		fail(w, 400, "invalid_composer_archive", "Supply a bounded library ZIP whose composer.json matches the distribution coordinate.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	metadata, err := json.Marshal(store.ComposerPackage{Package: packageMetadata, SHA1: hex.EncodeToString(checksum.Sum(nil)), Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err = s.DB.PublishComposer(ctx, i, repo, store.Artifact{Path: coordinate.Path(), Digest: object.Digest, Size: object.Size,
		MediaType: store.ComposerMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

// composerGroupVia carries the group a proxy member answers through, so the
// group's review applies to what the proxy lists.
type composerGroupVia struct{}

// composerGroupProxyVersions lists a package that no hosted member of a group
// owns from the first proxy member whose remote lists it, with distribution
// URLs pinned through the group. found is false when no proxy member lists it.
func (s *Server) composerGroupProxyVersions(r *http.Request, i store.Identity, group store.Repository, base, name string, development bool) ([]composerVersion, bool, error) {
	ctx := r.Context()
	owned, proxies, err := s.DB.ComposerGroupRoute(ctx, i, group.Name, name, group.SourceRevision)
	if err != nil || owned {
		return nil, false, err
	}
	via := r.WithContext(context.WithValue(ctx, composerGroupVia{}, group))
	for _, proxy := range proxies {
		rows, err := s.composerProxyVersions(via, i, proxy, base, name, development)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, true, err
		}
		return rows, true, nil
	}
	return nil, false, nil
}

// composerGroupProxyArchive serves a digest-pinned distribution of a package
// that no hosted member of a group owns from the first proxy member whose
// catalog binds it, under the group's policy as well as the proxy's. ok is
// false when no proxy member serves it.
func (s *Server) composerGroupProxyArchive(r *http.Request, i store.Identity, group store.Repository, coordinate composer.Coordinate, digest string,
	firstFetch bool) (resolvedArtifact, bool, error) {
	ctx := r.Context()
	owned, proxies, err := s.DB.ComposerGroupRoute(ctx, i, group.Name, coordinate.Name, group.SourceRevision)
	if err != nil || owned {
		return resolvedArtifact{}, false, err
	}
	for _, proxy := range proxies {
		resolved, err := s.composerProxyArchive(ctx, i, proxy, coordinate, digest, firstFetch, forceRefresh(r))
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
