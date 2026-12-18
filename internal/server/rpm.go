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
	if store.IsRPMRepodataFile(p) {
		s.rpmRepodataSigning(w, r, i, repo, p)
		return
	}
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
	repomd, files, err := s.rpmRepodata(r.Context(), i, repo)
	if err != nil {
		respondErr(w, err)
		return
	}
	var body []byte
	media := "application/gzip"
	if name == "repomd.xml" {
		body, media = repomd, "text/xml; charset=utf-8"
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

// rpmRepodata renders the live repomd.xml and the content-addressed data
// files it names from one consistent read.
func (s *Server) rpmRepodata(ctx context.Context, i store.Identity, repo store.Repository) ([]byte, map[string][]byte, error) {
	entries, err := s.DB.RPMIndex(ctx, i, repo.Name, repo.SourceRevision, s.NativeVersionLimit, s.NativeMetadataBytes)
	if err != nil {
		return nil, nil, err
	}
	fragments := make([]rpm.Fragments, len(entries))
	var revision int64
	for n, e := range entries {
		fragments[n] = e.Fragments
		// The revision is the newest package's publication time as its
		// fragment records it, which a replica keeps, so a replica of the
		// same packages renders the same repomd.xml and serves its signature.
		if published, ok := e.Fragments.FileTime(); ok {
			revision = max(revision, published)
		} else {
			revision = max(revision, e.Created.Unix())
		}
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
			return nil, nil, err
		}
		d := rpm.Data{Type: doc.kind, Checksum: crypt.Digest(compressed), OpenChecksum: crypt.Digest(doc.raw), Size: int64(len(compressed)), OpenSize: int64(len(doc.raw))}
		data = append(data, d)
		files[strings.TrimPrefix(d.Href(), "repodata/")] = compressed
	}
	return rpm.Repomd(revision, data), files, nil
}

// rpmRepodataSigning accepts and serves a hosted or group repository's
// repodata signing key and the detached signature over its live repomd.xml
// (ADR 0124). cratectl never signs: an administrator signs the live
// repomd.xml with the customer's key. The signature must verify with the
// published key, and it is served only while it signs the live repomd.xml,
// so any change to the repository fences it until it is signed again.
func (s *Server) rpmRepodataSigning(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	ctx := r.Context()
	signature := path == store.RPMRepomdSignaturePath
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a, err := s.DB.RPMRepodataFile(ctx, i, repo.Name, path)
		if err == nil && signature {
			var live []byte
			if live, _, err = s.rpmRepodata(ctx, i, repo); err == nil {
				var binding store.RPMRepomdSignature
				if json.Unmarshal(a.Metadata, &binding) != nil || binding.RepomdSHA256 != crypt.Digest(live) {
					err = store.ErrNotFound
				}
			}
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: repo})
	case http.MethodPut:
		limit := crypt.MaxOpenPGPKeyBytes
		if signature {
			limit = crypt.MaxOpenPGPSignatureBytes
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
		if err != nil {
			fail(w, 413, "rpm_repodata_signing_budget", "Supply an ASCII-armored public key or detached signature within the upload limit.")
			return
		}
		var metadata []byte
		media := store.RPMKeyMedia
		if !signature {
			id, err := crypt.OpenPGPKeyID(raw)
			if err != nil {
				fail(w, 422, "invalid_rpm_repodata_key", "Publish one ASCII-armored RSA or Ed25519 public key, as gpg --export --armor writes it.")
				return
			}
			metadata, err = json.Marshal(store.RPMRepomdKey{KeyID: id, Validated: true})
			if err != nil {
				respondErr(w, err)
				return
			}
		} else {
			key, err := s.DB.RPMRepodataFile(ctx, i, repo.Name, store.RPMRepomdKeyPath)
			if errors.Is(err, store.ErrNotFound) {
				fail(w, 409, "rpm_repodata_key_required", "Publish the repodata signing key at repodata/repomd.xml.key first.")
				return
			}
			var armored, live []byte
			if err == nil {
				armored, err = s.readSmallArtifact(ctx, i.Tenant, key, crypt.MaxOpenPGPKeyBytes)
			}
			if err == nil {
				live, _, err = s.rpmRepodata(ctx, i, repo)
			}
			if err != nil {
				respondErr(w, err)
				return
			}
			id, err := crypt.VerifyOpenPGPDetached(armored, raw, live)
			if err != nil {
				fail(w, 422, "invalid_rpm_repodata_signature", "Sign the live repodata/repomd.xml with the published key: gpg --armor --detach-sign repomd.xml.")
				return
			}
			media = store.RPMSignatureMedia
			if metadata, err = json.Marshal(store.RPMRepomdSignature{RepomdSHA256: crypt.Digest(live), KeyID: id, Validated: true}); err != nil {
				respondErr(w, err)
				return
			}
		}
		object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
		if err != nil {
			respondErr(w, err)
			return
		}
		if err := s.DB.PublishRPMRepodataFile(ctx, i, repo.Name, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size, MediaType: media, Metadata: metadata}); err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("X-Checksum-Sha256", object.Digest)
		w.WriteHeader(http.StatusCreated)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish the repodata key or signature with PUT or read it with GET.")
	}
}
