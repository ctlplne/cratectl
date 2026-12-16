// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/apk"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// apkRepository serves hosted and group Alpine repositories (ADR 0127):
// ARCH/APKINDEX.tar.gz signed by the customer, ARCH/APKINDEX.unsigned.tar.gz
// for signing, and packages under ARCH/ or noarch/.
func (s *Server) apkRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.apkProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	ctx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if arch, ok := store.ParseAPKIndexPath(p); ok {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			a, err := s.DB.APKIndex(ctx, i, repo.Name, arch, s.NativeVersionLimit, s.NativeMetadataBytes)
			if err != nil {
				respondErr(w, err)
				return
			}
			file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
			if err != nil {
				respondErr(w, err)
				return
			}
			defer file.Close()
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("ETag", `"sha256:`+a.Digest+`"`)
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeContent(w, r, "APKINDEX.tar.gz", a.Created, file)
		case http.MethodPut:
			s.publishAPKIndex(w, r, i, repo, arch)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Publish an abuild-signed index with PUT or read it with GET.")
		}
		return
	}
	if arch, ok := strings.CutSuffix(p, "/APKINDEX.unsigned.tar.gz"); ok {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read the unsigned index to sign with GET.")
			return
		}
		index, err := s.DB.APKUnsignedIndex(ctx, i, repo.Name, arch, s.NativeVersionLimit, s.NativeMetadataBytes)
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("ETag", `"sha256:`+crypt.Digest(index)+`"`)
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "APKINDEX.tar.gz", time.Time{}, bytes.NewReader(index))
		return
	}
	arch, file, ok := apk.ParsePath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if group {
			fail(w, 405, "method_not_allowed", "Publish to a hosted member of the group.")
			return
		}
		s.publishAPK(w, r, i, repo.Name, p)
	case http.MethodGet, http.MethodHead:
		if group {
			a, owner, err := s.DB.APKGroupPackage(ctx, i, repo.Name, arch, file, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		// An architecture's directory also serves noarch packages.
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if errors.Is(err, store.ErrNotFound) && arch != "noarch" {
			resolved, err = s.resolve(ctx, i, repo, "noarch/"+file, false)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish an Alpine package with PUT or consume it with GET or HEAD.")
	}
}

func (s *Server) publishAPK(w http.ResponseWriter, r *http.Request, i store.Identity, repo, path string) {
	if r.ContentLength > apk.MaxPackageBytes {
		fail(w, 413, "apk_package_budget", "Reduce the Alpine package within the upload limit.")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, http.MaxBytesReader(w, r.Body, apk.MaxPackageBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "apk_package_budget", "Reduce the Alpine package within the upload limit.")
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
	pkg, err := apk.Inspect(file, object.Size)
	file.Close()
	if errors.Is(err, apk.ErrPackage) {
		fail(w, 400, "invalid_apk_package", "Publish an Alpine v2 package (abuild output) whose .PKGINFO names a valid package, version and architecture.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if pkg.Path() != path {
		fail(w, 409, "apk_coordinate_mismatch", "Publish to ARCH/NAME-VERSION.apk as named in the package's .PKGINFO (noarch packages under noarch/).")
		return
	}
	metadata, err := json.Marshal(store.APKPackage{Stanza: pkg.Stanza(), Arch: pkg.Arch, Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishAPK(r.Context(), i, repo, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size, MediaType: store.APKMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) publishAPKIndex(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, arch string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, apk.MaxIndexBytes))
	if err != nil {
		fail(w, 413, "apk_index_budget", "Supply a signed index within the upload limit.")
		return
	}
	unsigned, err := apk.SplitSigned(raw)
	if err != nil {
		fail(w, 400, "invalid_apk_index", "Supply the unsigned index from APKINDEX.unsigned.tar.gz signed with abuild-sign.")
		return
	}
	metadata, err := json.Marshal(store.APKSignedIndex{UnsignedSHA256: crypt.Digest(unsigned), UnsignedSize: int64(len(unsigned)), Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishAPKIndex(r.Context(), i, repo.Name, arch, store.Artifact{Path: store.APKIndexPath(arch), Digest: object.Digest, Size: object.Size,
		MediaType: store.APKIndexMedia, Metadata: metadata}, s.NativeVersionLimit, s.NativeMetadataBytes); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}
