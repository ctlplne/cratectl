// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/bower"
	"ctlplne.dev/cratectl/internal/store"
)

// bowerRepository serves a hosted Bower repository (ADR 0151) at
// /bower/REPO/: the registry lookup packages/NAME, each package as a git
// repository NAME.git over git's dumb HTTP protocol, and publication of
// NAME/VERSION.tar.gz.
func (s *Server) bowerRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	switch repo.Mode {
	case "group":
		s.bowerGroup(w, r, i, repo, p)
		return
	case "proxy":
		s.bowerProxy(w, r, i, repo, p)
		return
	case "hosted":
	default:
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	r = r.WithContext(ctx)
	if name, version, ok := bower.ParsePackagePath(p); ok {
		switch r.Method {
		case http.MethodPut:
			s.publishBower(w, r, i, repo.Name, p, name, version)
		case http.MethodGet, http.MethodHead:
			resolved, err := s.resolve(ctx, i, repo, p, false)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolved)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Publish NAME/VERSION.tar.gz with PUT.")
		}
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Bower and git read this repository with GET.")
		return
	}
	if _, _, ok := bower.ParseObjectPath(p); ok {
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	name, rest, isGit := strings.Cut(p, ".git/")
	lookup, isLookup := strings.CutPrefix(p, "packages/")
	if isLookup {
		name = lookup
	}
	if (!isGit && !isLookup) || !bower.ValidName(name) {
		respondErr(w, store.ErrNotFound)
		return
	}
	versions, err := s.DB.BowerVersions(ctx, i, repo.Name, name)
	if err != nil {
		respondErr(w, err)
		return
	}
	if len(versions) == 0 {
		respondErr(w, store.ErrNotFound)
		return
	}
	text := func(body string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(body))
	}
	switch {
	case isLookup:
		w.Header().Set("Cache-Control", "no-cache")
		writeJSON(w, 200, map[string]string{"name": name, "url": s.url("/bower/" + repo.Name + "/" + name + ".git")})
	case rest == "HEAD":
		text("ref: refs/heads/main\n")
	case rest == "info/refs":
		// Served as the dumb protocol's plain list; git falls back from
		// the smart protocol on its content type.
		ordered := make([]*semver.Version, 0, len(versions))
		for v := range versions {
			if parsed, err := semver.StrictNewVersion(v); err == nil {
				ordered = append(ordered, parsed)
			}
		}
		sort.Sort(semver.Collection(ordered))
		var b strings.Builder
		if len(ordered) > 0 {
			b.WriteString(versions[ordered[len(ordered)-1].Original()] + "\trefs/heads/main\n")
		}
		tags := make([]string, 0, len(ordered))
		for _, v := range ordered {
			tags = append(tags, versions[v.Original()]+"\trefs/tags/v"+v.Original()+"\n")
		}
		sort.Slice(tags, func(a, c int) bool { return strings.Split(tags[a], "\t")[1] < strings.Split(tags[c], "\t")[1] })
		b.WriteString(strings.Join(tags, ""))
		text(b.String())
	case rest == "objects/info/packs":
		text("")
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func (s *Server) publishBower(w http.ResponseWriter, r *http.Request, i store.Identity, repo, p, name, version string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bower.MaxPackageBytes))
	if err != nil {
		fail(w, 413, "bower_package_budget", "Reduce the package within the upload limit.")
		return
	}
	pkg, objects, err := s.bowerArtifacts(r.Context(), i, p, name, version, raw)
	var fault bowerFault
	if errors.As(err, &fault) {
		fail(w, 400, "invalid_bower_package", "Publish a gzip tarball whose bower.json names the package: "+fault.Error()+".")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishBower(r.Context(), i, repo, pkg, objects); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, 409, "bower_version_exists", "This version is already published with other content; publish a new version.")
			return
		}
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", pkg.Digest)
	w.WriteHeader(http.StatusCreated)
}

// bowerFault is what is wrong with a tarball that a client sent.
type bowerFault struct{ error }

// bowerArtifacts stores a version's tarball and git objects and returns
// their references.
func (s *Server) bowerArtifacts(ctx context.Context, i store.Identity, p, name, version string, raw []byte) (store.Artifact, []store.Artifact, error) {
	built, commit, err := bower.Build(raw, name, version)
	if err != nil {
		return store.Artifact{}, nil, bowerFault{err}
	}
	put := func(data []byte) (blob.Object, error) {
		return s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	}
	objects := make([]store.Artifact, 0, len(built))
	for _, o := range built {
		stored, err := put(o.Bytes)
		if err != nil {
			return store.Artifact{}, nil, err
		}
		metadata, _ := json.Marshal(store.BowerResource{Kind: "object", Name: name, ObjectID: o.ID, Validated: true})
		objects = append(objects, store.Artifact{Path: bower.ObjectPath(name, o.ID), Digest: stored.Digest, Size: stored.Size, MediaType: store.BowerObjectMedia, Metadata: metadata})
	}
	stored, err := put(raw)
	if err != nil {
		return store.Artifact{}, nil, err
	}
	metadata, _ := json.Marshal(store.BowerResource{Kind: "package", Name: name, Version: version, Commit: commit, Validated: true})
	return store.Artifact{Path: p, Digest: stored.Digest, Size: stored.Size, MediaType: store.BowerPackageMedia, Metadata: metadata}, objects, nil
}

// releaseBowerObjects adds the git objects of each Bower package a release
// request names. Stock bower fetches a version through its deterministic
// commit, so a release records the objects bower.Build derives from the
// stored tarball, and only those: other versions' objects stay behind.
// Entries this cannot read are left for CreateRelease to refuse.
func (s *Server) releaseBowerObjects(ctx context.Context, i store.Identity, requested []store.ReleaseArtifact) ([]store.ReleaseArtifact, error) {
	out := append([]store.ReleaseArtifact(nil), requested...)
	named := map[string]bool{}
	for _, a := range requested {
		named[a.Repository+"\x00"+a.Path] = true
	}
	for _, a := range requested {
		name, version, ok := bower.ParsePackagePath(a.Path)
		if !ok || !store.Name.MatchString(a.Repository) {
			continue
		}
		repo, err := s.DB.Repository(ctx, i, a.Repository)
		if err != nil || repo.Format != store.BowerFormat {
			continue
		}
		stored, err := s.DB.Artifact(ctx, i, a.Repository, a.Path)
		if err != nil {
			continue
		}
		file, err := s.Blobs.OpenVerified(ctx, i.Tenant, stored.Digest, stored.Size)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(file, bower.MaxPackageBytes+1))
		file.Close()
		if err != nil {
			return nil, err
		}
		objects, _, err := bower.Build(raw, name, version)
		if err != nil {
			return nil, fmt.Errorf("%w: %s/%s is not a Bower package", store.ErrConflict, a.Repository, a.Path)
		}
		for _, o := range objects {
			p := bower.ObjectPath(name, o.ID)
			if !named[a.Repository+"\x00"+p] {
				named[a.Repository+"\x00"+p] = true
				out = append(out, store.ReleaseArtifact{Repository: a.Repository, Path: p})
			}
		}
	}
	if len(out) > store.MaxReleaseArtifacts {
		return nil, fmt.Errorf("%w: the release would hold %d files, more than %d", store.ErrConflict, len(out), store.MaxReleaseArtifacts)
	}
	return out, nil
}

// replicationDeriveBower re-validates a replicated Bower file.
func (s *Server) replicationDeriveBower(ctx context.Context, i store.Identity, e *store.ReplicationEntry, object blob.Object) string {
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	raw, err := io.ReadAll(io.LimitReader(file, bower.MaxPackageBytes+1))
	file.Close()
	if err != nil {
		return "upstream_integrity_failure"
	}
	if name, version, ok := bower.ParsePackagePath(e.Path); ok {
		_, commit, err := bower.Build(raw, name, version)
		if err != nil {
			return "upstream_archive_invalid"
		}
		e.Metadata, _ = json.Marshal(store.BowerResource{Kind: "package", Name: name, Version: version, Commit: commit, Validated: true})
		e.MediaType = store.BowerPackageMedia
		return ""
	}
	name, id, ok := bower.ParseObjectPath(e.Path)
	if !ok || bower.CheckObject(id, raw) != nil {
		return "upstream_metadata_invalid"
	}
	e.Metadata, _ = json.Marshal(store.BowerResource{Kind: "object", Name: name, ObjectID: id, Validated: true})
	e.MediaType = store.BowerObjectMedia
	return ""
}
