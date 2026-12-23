// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

var ociDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var ociTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// ociRequestPath is the path selectors match for a request that names one
// image: IMAGE/manifests/REFERENCE, IMAGE/blobs/DIGEST, IMAGE/tags/list,
// IMAGE/referrers/DIGEST or IMAGE/blobs/uploads, with the session's name if
// it has one (ADR 0242). The names are those that oci itself reads.
func ociRequestPath(p string) string {
	image, operation, ref := parseOCIPath(p)
	if !store.ValidOCIImage(image) || ref == "" && operation != "tags/list" && operation != "blobs/uploads" {
		return ""
	}
	selected := image + "/" + operation
	if ref != "" {
		selected += "/" + ref
	}
	if !ValidPath(selected) {
		return ""
	}
	return selected
}

func (s *Server) oci(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	image, operation, ref := parseOCIPath(p)
	if !store.ValidOCIImage(image) {
		fail(w, 400, "NAME_INVALID", "Use a valid OCI image name within the tenant repository.")
		return
	}
	ctx := r.Context()
	switch operation {
	case "blobs/uploads":
		s.ociUpload(w, r, i, repo, image, ref)
	case "blobs":
		if !ociDigest.MatchString(ref) {
			fail(w, 400, "DIGEST_INVALID", "Use a SHA-256 digest.")
			return
		}
		if r.Method == "DELETE" {
			s.deleteOCI(w, r, i, repo, image, "blobs", ref)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			fail(w, 405, "UNSUPPORTED", "Use the upload workflow.")
			return
		}
		resolved, e := s.resolveOCI(ctx, i, repo, image, "blobs", ref, forceRefresh(r))
		if e != nil {
			respondErr(w, e)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	case "manifests":
		if !ociDigest.MatchString(ref) && !ociTag.MatchString(ref) {
			fail(w, 400, "TAG_INVALID", "Use a valid tag or SHA-256 digest.")
			return
		}
		if r.Method == "DELETE" {
			s.deleteOCI(w, r, i, repo, image, "manifests", ref)
			return
		}
		if r.Method == "GET" || r.Method == "HEAD" {
			resolved, e := s.resolveOCI(ctx, i, repo, image, "manifests", ref, forceRefresh(r))
			if e != nil {
				respondErr(w, e)
				return
			}
			// A signature policy gates consumers' pulls (GET) of the images
			// its repository holds, through a group as well as directly: a
			// group applies the policy of the member that serves the image.
			// Writers of that repository, who publish and sign, can fetch an
			// image before it is signed; HEAD only reports the digest.
			holder := repo
			if repo.Mode == "group" {
				holder = resolved.source
			}
			if r.Method == "GET" && holder.Settings.SignaturePolicy != nil && s.DB.AuthorizeWrite(ctx, i, holder.Name) != nil {
				report, allowed, e := s.enforceSignaturePolicy(ctx, i, holder, image, resolved.artifact)
				if e != nil {
					respondErr(w, e)
					return
				}
				if !allowed {
					policyWithheld(w, "signature")
					writeJSON(w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": "DENIED", "message": "the image lacks verified signatures or attestations required by this repository's policy", "detail": map[string]any{"missing_predicates": report.Missing}}}})
					return
				}
			}
			s.serveResolvedArtifact(w, r, i, resolved)
			return
		}
		if r.Method != "PUT" {
			fail(w, 405, "UNSUPPORTED", "Publish a manifest with PUT.")
			return
		}
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, ociManifestBytes))
		if e != nil {
			fail(w, 413, "MANIFEST_INVALID", "Limit a manifest to 4 MiB.")
			return
		}
		manifest, e := parseOCIManifest(data, r.Header.Get("Content-Type"))
		if e != nil {
			fail(w, 400, "MANIFEST_INVALID", "Use an unambiguous OCI/Docker schema v2 manifest or index with complete descriptors and matching content type.")
			return
		}
		metadata := manifest.metadata(image)

		digest := "sha256:" + crypt.Digest(data)
		if ociDigest.MatchString(ref) && digest != ref {
			fail(w, 400, "DIGEST_INVALID", "Manifest bytes differ from the requested digest.")
			return
		}
		obj, e := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), strings.TrimPrefix(digest, "sha256:"), int64(len(data)))
		if e != nil {
			respondErr(w, e)
			return
		}
		_, e = s.DB.MutateRepository(ctx, i, repo.Name, "", "", "oci.manifest.published", func(tx pgx.Tx) (any, int, error) {
			a := store.Artifact{Path: image + "/manifests/" + digest, Digest: obj.Digest, Size: obj.Size, MediaType: manifest.MediaType}
			tag := ""
			if !ociDigest.MatchString(ref) {
				tag = ref
			}
			if e := store.PublishOCI(ctx, tx, i, repo.Name, image, tag, a, metadata); e != nil {
				return nil, 0, e
			}
			return map[string]string{"repository": repo.Name, "image": image, "reference": ref, "digest": digest}, 201, nil
		})
		if e != nil {
			respondErr(w, e)
			return
		}
		if manifest.Subject != nil {
			w.Header().Set("OCI-Subject", manifest.Subject.Digest)
		}
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("Location", s.url("/v2/"+repo.Name+"/"+image+"/manifests/"+digest))
		w.WriteHeader(201)
	case "referrers":
		if r.Method != "GET" && r.Method != "HEAD" {
			fail(w, 405, "UNSUPPORTED", "Discover referrers with GET or HEAD.")
			return
		}
		kind := r.URL.Query().Get("artifactType")
		if !ociDigest.MatchString(ref) || (kind != "" && !ociMedia.MatchString(kind)) || len(r.URL.Query()["artifactType"]) > 1 {
			fail(w, 400, "DIGEST_INVALID", "Choose a SHA-256 subject and an optional artifact media type.")
			return
		}
		s.serveOCIDiscoveryPage(w, r, repo, image, "referrers", ref, kind, i)
	case "tags/list":
		if r.Method != "GET" && r.Method != "HEAD" {
			fail(w, 405, "UNSUPPORTED", "List tags with GET or HEAD.")
			return
		}
		s.serveOCIDiscoveryPage(w, r, repo, image, "tags/list", "", "", i)
	default:
		fail(w, 404, "UNSUPPORTED", "This OCI operation is not implemented; see the format ledger.")
	}
}
