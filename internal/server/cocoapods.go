// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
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
	if p == podTrunkPushPath {
		s.podTrunkPush(w, r, i, repo)
		return
	}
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
		lines := map[string]string{}
		shard := strings.TrimSuffix(strings.TrimPrefix(p, "all_pods_versions_"), ".txt")
		for name, list := range versions {
			if p == "all_pods.txt" {
				lines[name] = name
			} else if strings.Join(podspec.Shard(name), "_") == shard {
				lines[name] = name + "/" + strings.Join(list, "/")
			}
		}
		if group {
			proxied, err := s.podGroupProxyIndex(r.Context(), i, repo, p, versions, forceRefresh(r))
			if err != nil {
				respondErr(w, err)
				return
			}
			for name, line := range proxied {
				lines[name] = line
			}
		}
		names := make([]string, 0, len(lines))
		for name := range lines {
			names = append(names, name)
		}
		sort.Strings(names)
		var b strings.Builder
		for _, name := range names {
			b.WriteString(lines[name] + "\n")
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
		if errors.Is(err, store.ErrNotFound) {
			// No hosted member owns the pod: the proxy member that answers
			// for it serves the version under the group's URL and review.
			var proxy store.Repository
			if proxy, err = s.podGroupProxy(r.Context(), i, repo, c.Name, forceRefresh(r)); err == nil {
				s.cocoapodsProxyVersion(w, r, i, proxy, c, archive, &repo)
				return
			}
		}
	} else {
		spec, file, err = s.DB.PodVersion(r.Context(), i, repo.Name, c)
		// A version's archive is published before its podspec, and pod
		// trunk push lints the podspec by downloading that archive, so a
		// writer reads back an archive whose podspec has not been published
		// yet; readers see the version only once its podspec is (ADR 0207).
		if errors.Is(err, store.ErrNotFound) && archive && s.DB.AuthorizeWrite(r.Context(), i, repo.Name) == nil {
			s.serveArtifact(w, r, i, repo, c.ArchivePath())
			return
		}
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
		s.serveArtifact(w, r, i, repo, file.Path)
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

// maxPodGroupProxyNames bounds the pods a group takes from its proxy members'
// copy of one index file.
const maxPodGroupProxyNames = 1 << 20

// podGroupProxyIndex returns the lines a group's proxy members add to one
// index file for pods no hosted member owns: each pod from the first proxy
// member, in order, that its namespace owner allows and whose index lists
// it. For a versions shard, pods a hosted member owns, even with no
// consumable version, are left out; all_pods.txt lists names only.
func (s *Server) podGroupProxyIndex(ctx context.Context, i store.Identity, group store.Repository, file string, hosted map[string][]string, force bool) (map[string]string, error) {
	proxies, err := s.DB.PodGroupProxies(ctx, i, group.Name, "", group.SourceRevision)
	if err != nil || len(proxies) == 0 {
		return nil, err
	}
	cached, ok := store.PodProxyIndexPath(file)
	if !ok {
		return nil, store.ErrNotFound
	}
	chosen := map[string]string{}
	for _, proxy := range proxies {
		err := s.podProxyIndexLines(ctx, i, proxy, cached, force, func(name, line string) error {
			if _, taken := hosted[name]; taken || chosen[name] != "" || !slices.Contains(store.MembersForPath(group, "pods/"+name+"/"), proxy.Name) {
				return nil
			}
			if len(chosen) == maxPodGroupProxyNames {
				return store.ErrMetadataLimit
			}
			chosen[name] = line
			return nil
		})
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	if file != "all_pods.txt" && len(chosen) > 0 {
		names := make([]string, 0, len(chosen))
		for name := range chosen {
			names = append(names, name)
		}
		owned, err := s.DB.PodGroupOwnedPods(ctx, i, group.Name, group.SourceRevision, names)
		if err != nil {
			return nil, err
		}
		for name := range owned {
			delete(chosen, name)
		}
	}
	return chosen, nil
}

// podGroupProxy returns the proxy member that answers for a pod no hosted
// member of the group owns: the first its namespace owner allows whose
// versions shard lists it.
func (s *Server) podGroupProxy(ctx context.Context, i store.Identity, group store.Repository, name string, force bool) (store.Repository, error) {
	proxies, err := s.DB.PodGroupProxies(ctx, i, group.Name, name, group.SourceRevision)
	if err != nil {
		return store.Repository{}, err
	}
	cached, _ := store.PodProxyIndexPath("all_pods_versions_" + strings.Join(podspec.Shard(name), "_") + ".txt")
	for _, proxy := range proxies {
		listed := false
		err := s.podProxyIndexLines(ctx, i, proxy, cached, force, func(pod, _ string) error {
			listed = listed || pod == name
			return nil
		})
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return store.Repository{}, err
		}
		if listed {
			return proxy, nil
		}
	}
	return store.Repository{}, store.ErrNotFound
}

// podProxyIndexLines reads one cached index file of a proxy line by line,
// passing each pod name and its line.
func (s *Server) podProxyIndexLines(ctx context.Context, i store.Identity, proxy store.Repository, cached string, force bool, each func(name, line string) error) error {
	resolved, err := s.resolveProxy(ctx, i, proxy, cached, force)
	if err != nil {
		return err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(io.LimitReader(file, store.MaxPodIndexBytes))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		name, _, _ := strings.Cut(line, "/")
		if line == "" || !podspec.ValidName(name) {
			continue
		}
		if err := each(name, line); err != nil {
			return err
		}
	}
	if scanner.Err() != nil {
		return store.ErrMetadataLimit
	}
	return nil
}

// publishPod stores a pod archive after checking it, or a JSON podspec that
// names the path's pod and version once its archive exists.
func (s *Server) publishPod(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c podspec.Coordinate, kind, p string) {
	limit := int64(podspec.MaxArchiveBytes)
	if kind == "spec" {
		limit = podspec.MaxSpecBytes
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.storePod(ctx, i, repo, c, kind, p, http.MaxBytesReader(w, r.Body, limit), r.ContentLength); err != nil {
		var refusal podRefusal
		if errors.As(err, &refusal) {
			fail(w, refusal.status, refusal.code, refusal.action)
			return
		}
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// podRefusal is a publication refused for its content or size.
type podRefusal struct {
	status       int
	code, action string
}

func (e podRefusal) Error() string { return e.code }

var (
	errPodBudget  = podRefusal{413, "cocoapods_budget", "Reduce the pod file within the upload limit."}
	errPodInvalid = podRefusal{400, "invalid_cocoapods_pod", "Upload a gzip tar of safe relative files, then a JSON podspec naming this pod and version."}
)

// storePod checks a pod archive or JSON podspec read from body, which the
// caller bounds, and publishes it at p; a podspec needs its archive first.
func (s *Server) storePod(ctx context.Context, i store.Identity, repo store.Repository, c podspec.Coordinate, kind, p string, body io.Reader, size int64) error {
	limit := int64(podspec.MaxArchiveBytes)
	media := store.PodArchiveMedia
	if kind == "spec" {
		limit, media = podspec.MaxSpecBytes, store.PodSpecMedia
	}
	if size > limit {
		return errPodBudget
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, body, "", size)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return errPodBudget
		}
		return err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return err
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
		return ctx.Err()
	}
	if err != nil {
		return errPodInvalid
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return s.DB.PublishPod(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: media, Metadata: encoded})
}
