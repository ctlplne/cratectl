// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/store"
)

// cocoapods serves hosted and group repositories as a CocoaPods CDN source
// (ADR 0120): CocoaPods-version.yml, all_pods.txt, the sharded
// all_pods_versions files, JSON podspecs under Specs/ pointing at stored
// archives, and the archives under pods/.
func (s *Server) cocoapods(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.cocoapodsProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	if c, kind, ok := podspec.ParsePath(p); ok && r.Method == http.MethodPut {
		if group {
			fail(w, 405, "method_not_allowed", "Publish to a hosted member of the group.")
			return
		}
		s.publishPod(w, r, i, repo, c, kind, p)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the CDN source with GET; publish pods/NAME/VERSION files with PUT.")
		return
	}
	specs := func() ([]store.Artifact, bool) {
		var list []store.Artifact
		var err error
		if group {
			list, err = s.DB.PodGroupSpecs(r.Context(), i, repo.Name, repo.SourceRevision, s.NativeVersionLimit)
		} else {
			list, err = s.DB.PodSpecs(r.Context(), i, repo.Name, s.NativeVersionLimit)
		}
		if err != nil {
			respondErr(w, err)
			return nil, false
		}
		return list, true
	}
	text := func(body string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		io.WriteString(w, body)
	}
	switch {
	case p == "CocoaPods-version.yml":
		text(podspec.VersionFile)
		return
	case p == "all_pods.txt" || strings.HasPrefix(p, "all_pods_versions_") && strings.HasSuffix(p, ".txt"):
		list, ok := specs()
		if !ok {
			return
		}
		versions := map[string][]string{}
		for _, a := range list {
			c, _, ok := podspec.ParsePath(a.Path)
			if ok {
				versions[c.Name] = append(versions[c.Name], c.Version)
			}
		}
		names := make([]string, 0, len(versions))
		for name := range versions {
			names = append(names, name)
		}
		sort.Strings(names)
		var b strings.Builder
		shard := strings.TrimSuffix(strings.TrimPrefix(p, "all_pods_versions_"), ".txt")
		for _, name := range names {
			if p == "all_pods.txt" {
				b.WriteString(name + "\n")
			} else if strings.Join(podspec.Shard(name), "_") == shard {
				b.WriteString(name + "/" + strings.Join(versions[name], "/") + "\n")
			}
		}
		text(b.String())
		return
	}
	var c podspec.Coordinate
	parts := strings.Split(p, "/")
	archive := false
	switch {
	case len(parts) == 7 && parts[0] == "Specs" && parts[6] == parts[4]+".podspec.json":
		c = podspec.Coordinate{Name: parts[4], Version: parts[5]}
		if strings.Join(parts[1:4], "/") != strings.Join(podspec.Shard(c.Name), "/") {
			respondErr(w, store.ErrNotFound)
			return
		}
	default:
		parsed, kind, ok := podspec.ParsePath(p)
		if !ok || kind != "archive" {
			respondErr(w, store.ErrNotFound)
			return
		}
		c, archive = parsed, true
	}
	if !podspec.ValidName(c.Name) || !podspec.ValidVersion(c.Version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	var spec, file store.Artifact
	var owner store.Repository
	var err error
	if group {
		spec, file, owner, err = s.DB.PodGroupVersion(r.Context(), i, repo.Name, c, repo.SourceRevision)
	} else {
		spec, file, err = s.DB.PodVersion(r.Context(), i, repo.Name, c)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if archive {
		if group {
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: file, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		s.serveArtifact(w, r, i, repo.Name, file.Path)
		return
	}
	var stored store.PodArtifact
	if json.Unmarshal(spec.Metadata, &stored) != nil {
		respondErr(w, store.ErrConflict)
		return
	}
	served, err := podspec.Serve(stored.Spec, c, s.url("/cocoapods/"+repo.Name+"/"+c.ArchivePath()), file.Digest)
	if err != nil {
		respondErr(w, store.ErrConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(served)
}

// publishPod stores a pod archive after checking it, or a JSON podspec that
// names the path's pod and version once its archive exists.
func (s *Server) publishPod(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c podspec.Coordinate, kind, p string) {
	limit := int64(podspec.MaxArchiveBytes)
	media := store.PodArchiveMedia
	if kind == "spec" {
		limit, media = podspec.MaxSpecBytes, store.PodSpecMedia
	}
	if r.ContentLength > limit {
		fail(w, 413, "cocoapods_budget", "Reduce the pod file within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, limit), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "cocoapods_budget", "Reduce the pod file within the upload limit.")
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
	metadata := store.PodArtifact{Validated: true}
	if kind == "archive" {
		err = podspec.InspectArchive(ctx, file)
	} else {
		var raw []byte
		if raw, err = io.ReadAll(io.LimitReader(file, podspec.MaxSpecBytes+1)); err == nil {
			if _, err = podspec.CheckSpec(raw, c); err == nil {
				metadata.Spec = raw
			}
		}
	}
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_cocoapods_pod", "Upload a gzip tar of safe relative files, then a JSON podspec naming this pod and version.")
		return
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishPod(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: media, Metadata: encoded}); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
