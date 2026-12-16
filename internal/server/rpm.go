// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rpm"
	"ctlplne.dev/cratectl/internal/store"
)

// rpmRepository serves hosted and group RPM repositories (ADR 0124):
// packages under Packages/ and repodata assembled from current references.
func (s *Server) rpmRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.rpmProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	if strings.HasPrefix(p, "repodata/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read derived repodata with GET or HEAD.")
			return
		}
		s.serveRPMRepodata(w, r, i, repo, strings.TrimPrefix(p, "repodata/"))
		return
	}
	if !rpm.ValidLocation(p) {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	switch r.Method {
	case http.MethodPut:
		if group {
			fail(w, 405, "method_not_allowed", "Publish to a hosted member of the group.")
			return
		}
		s.publishRPM(w, r, i, repo.Name, p)
	case http.MethodGet, http.MethodHead:
		if group {
			a, owner, err := s.DB.RPMGroupPackage(ctx, i, repo.Name, p, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish an RPM with PUT or consume it with GET or HEAD.")
	}
}

func (s *Server) publishRPM(w http.ResponseWriter, r *http.Request, i store.Identity, repo, path string) {
	if r.ContentLength > rpm.MaxPackageBytes {
		fail(w, 413, "rpm_package_budget", "Reduce the RPM package within the upload limit.")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, http.MaxBytesReader(w, r.Body, rpm.MaxPackageBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "rpm_package_budget", "Reduce the RPM package within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(r.Context(), i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	pkg, err := rpm.Inspect(file, object.Size)
	file.Close()
	if errors.Is(err, rpm.ErrPackage) {
		fail(w, 400, "invalid_rpm_package", "Publish a binary RPM (v3 or v4 header) whose name, version, release and architecture are well formed; source RPMs are not served.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if pkg.Location() != path {
		fail(w, 409, "rpm_coordinate_mismatch", "Publish to Packages/FIRST-LETTER/NAME-VERSION-RELEASE.ARCH.rpm as named in the package header.")
		return
	}
	metadata, err := json.Marshal(store.RPMPackage{NEVRA: pkg.NEVRA(), Fragments: pkg.Render(object.Digest, object.Size, time.Now().Unix()), Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishRPM(r.Context(), i, repo, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size, MediaType: store.RPMMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

// serveRPMRepodata assembles repodata from one consistent read and serves
// repomd.xml or a content-addressed data file it names.
func (s *Server) serveRPMRepodata(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, name string) {
	entries, err := s.DB.RPMIndex(r.Context(), i, repo.Name, repo.SourceRevision, s.NativeVersionLimit, s.NativeMetadataBytes)
	if err != nil {
		respondErr(w, err)
		return
	}
	fragments := make([]rpm.Fragments, len(entries))
	var revision int64
	for n, e := range entries {
		fragments[n] = e.Fragments
		revision = max(revision, e.Created.Unix())
	}
	primary, filelists, other := rpm.Documents(fragments)
	data := []rpm.Data{}
	files := map[string][]byte{}
	for _, doc := range []struct {
		kind string
		raw  []byte
	}{{"primary", primary}, {"filelists", filelists}, {"other", other}} {
		compressed, err := rpm.Gzip(doc.raw)
		if err != nil {
			respondErr(w, err)
			return
		}
		d := rpm.Data{Type: doc.kind, Checksum: crypt.Digest(compressed), OpenChecksum: crypt.Digest(doc.raw), Size: int64(len(compressed)), OpenSize: int64(len(doc.raw))}
		data = append(data, d)
		files[strings.TrimPrefix(d.Href(), "repodata/")] = compressed
	}
	var body []byte
	media := "application/gzip"
	if name == "repomd.xml" {
		body, media = rpm.Repomd(revision, data), "text/xml; charset=utf-8"
	} else if b, ok := files[name]; ok {
		body = b
	} else {
		// A data file from an older repomd.xml: the client refetches
		// repomd.xml rather than reading bytes it did not name.
		respondErr(w, store.ErrNotFound)
		return
	}
	digest := crypt.Digest(body)
	w.Header().Set("Content-Type", media)
	w.Header().Set("ETag", `"sha256:`+digest+`"`)
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}
