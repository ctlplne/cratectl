// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"github.com/Masterminds/semver/v3"
)

const swiftJSON = "application/vnd.swift.registry.v1+json"

// swift serves the Swift package registry protocol (SE-0292 registry API v1).
// Manifests are returned as stored text; nothing in a release is evaluated.
func (s *Server) swift(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	w.Header().Set("Content-Version", "1")
	if repo.Mode != "hosted" && repo.Mode != "group" && repo.Mode != "proxy" {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch request {
	case "login":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(w, 405, "method_not_allowed", "Log in to the registry with POST.")
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	case "identifiers":
		if !swiftRead(w, r) {
			return
		}
		source := r.URL.Query().Get("url")
		if source == "" || len(source) > 2048 {
			fail(w, 400, "invalid_swift_lookup", "Supply one source repository URL.")
			return
		}
		var identifiers []string
		var err error
		if repo.Mode == "group" {
			identifiers, err = s.DB.SwiftGroupIdentifiers(r.Context(), i, repo.Name, source, repo.SourceRevision, 100)
		} else {
			identifiers, err = s.DB.SwiftIdentifiers(r.Context(), i, repo.Name, source, 100)
		}
		if err == nil && len(identifiers) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.writeSwiftJSON(w, r, map[string]any{"identifiers": identifiers})
		return
	}
	parts := strings.Split(request, "/")
	if len(parts) < 2 || len(parts) > 4 {
		respondErr(w, store.ErrNotFound)
		return
	}
	id, valid := swiftpkg.ParseIdentity(parts[0], strings.TrimSuffix(parts[1], ".json"))
	if !valid {
		fail(w, 400, "invalid_swift_identity", "Use a registry scope and package name such as example.greeter.")
		return
	}
	switch {
	case len(parts) == 2:
		if swiftRead(w, r) {
			s.swiftReleases(w, r, i, repo, id)
		}
	case len(parts) == 3 && strings.HasSuffix(parts[2], ".zip") && r.Method != http.MethodPut:
		if swiftRead(w, r) {
			s.swiftArchive(w, r, i, repo, id, strings.TrimSuffix(parts[2], ".zip"))
		}
	case len(parts) == 3 && r.Method == http.MethodPut && repo.Mode != "hosted":
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Swift group or proxy is read-only; publish to a hosted repository.")
	case len(parts) == 3 && r.Method == http.MethodPut:
		s.publishSwift(w, r, i, repo, id, parts[2])
	case len(parts) == 3:
		if swiftRead(w, r) {
			s.swiftReleaseMetadata(w, r, i, repo, id, strings.TrimSuffix(parts[2], ".json"))
		}
	case len(parts) == 4 && parts[3] == "Package.swift":
		if swiftRead(w, r) {
			s.swiftManifest(w, r, i, repo, id, parts[2])
		}
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func swiftRead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	fail(w, 405, "method_not_allowed", "Read registry resources with GET or HEAD.")
	return false
}

func (s *Server) writeSwiftJSON(w http.ResponseWriter, r *http.Request, value any) {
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

func (s *Server) swiftBase(repo store.Repository) string {
	return s.url("/swift/" + repo.Name + "/")
}

func (s *Server) swiftReleases(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, id swiftpkg.Identity) {
	var versions []string
	var err error
	if repo.Mode == "proxy" {
		versions, err = s.swiftProxyVersions(r.Context(), i, repo, id, forceRefresh(r), true)
	} else {
		var entries []store.SwiftReleaseEntry
		if repo.Mode == "group" {
			entries, err = s.DB.SwiftGroupReleases(r.Context(), i, repo.Name, id, repo.SourceRevision, s.NativeVersionLimit)
		} else {
			entries, err = s.DB.SwiftReleases(r.Context(), i, repo.Name, id, s.NativeVersionLimit, false)
		}
		for _, entry := range entries {
			versions = append(versions, entry.Version)
		}
		if repo.Mode == "group" && errors.Is(err, store.ErrNotFound) {
			var proxy store.Repository
			if proxy, err = s.swiftGroupProxy(r.Context(), i, repo, id, forceRefresh(r)); err == nil {
				versions, err = s.swiftProxyVersions(r.Context(), i, proxy, id, forceRefresh(r), true)
			}
		}
	}
	if err == nil && len(versions) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	slices.SortFunc(versions, func(a, b string) int {
		left, _ := semver.StrictNewVersion(a)
		right, _ := semver.StrictNewVersion(b)
		return cmp.Or(right.Compare(left), cmp.Compare(a, b))
	})
	base := s.swiftBase(repo) + id.Scope + "/" + id.Name + "/"
	releases := map[string]map[string]string{}
	for _, version := range versions {
		releases[version] = map[string]string{"url": base + version}
	}
	w.Header().Set("Link", `<`+base+versions[0]+`>; rel="latest-version"`)
	s.writeSwiftJSON(w, r, map[string]any{"releases": releases})
}

// swiftRelease reads a release through the shared resolution path, so review,
// denial, lifecycle and repository grants apply exactly as for downloads. In
// a group the release comes only from the member that owns the identity, and
// is admitted again with the group's revision on every read (ADR 0103).
func (s *Server) swiftRelease(ctx context.Context, i store.Identity, repo store.Repository, id swiftpkg.Identity, version string, force bool) (resolvedArtifact, store.SwiftRelease, error) {
	if !swiftpkg.ValidVersion(version) {
		return resolvedArtifact{}, store.SwiftRelease{}, store.ErrNotFound
	}
	var resolved resolvedArtifact
	var err error
	switch repo.Mode {
	case "proxy":
		resolved, err = s.swiftProxyRelease(ctx, i, repo, id, version, force)
	case "group":
		var source store.Repository
		resolved.artifact, source, err = s.DB.SwiftGroupArtifact(ctx, i, repo.Name, swiftpkg.ArchivePath(id, version), repo.SourceRevision)
		if errors.Is(err, store.ErrNotFound) {
			// No hosted member owns the identity: the proxy member that
			// answers for it serves the release, under the group's review.
			var proxy store.Repository
			if proxy, err = s.swiftGroupProxy(ctx, i, repo, id, force); err == nil {
				resolved, err = s.swiftProxyRelease(ctx, i, proxy, id, version, force)
				source = proxy
				if err == nil && proxy.RequireReview && resolved.artifact.Decision != "allowed" {
					err = store.ErrReviewRequired
				}
			}
		}
		resolved.source, resolved.groups, resolved.groupRevisions = source, []string{repo.Name}, map[string]int64{repo.Name: repo.SourceRevision}
	default:
		resolved, err = s.resolve(ctx, i, repo, swiftpkg.ArchivePath(id, version), false)
	}
	if err != nil {
		return resolved, store.SwiftRelease{}, err
	}
	release, err := store.ValidateSwiftArtifact(resolved.artifact)
	if err != nil {
		return resolved, release, err
	}
	// The repository holding the release applies its current signature
	// policy: in a group, the member that owns the identity.
	holder := repo
	if repo.Mode == "group" {
		holder = resolved.source
	}
	if !store.SwiftSignatureAdmitted(holder.Settings.SignaturePolicy, resolved.artifact.Digest, release.Signature) {
		return resolved, release, errSwiftSignaturePolicy
	}
	return resolved, release, nil
}

// swiftGroupProxy returns the proxy member that answers for an identity no
// hosted member of the group owns: the first, in member order, whose remote
// catalog of the package resolves. A failure other than absence stops the
// search rather than letting a later member answer.
func (s *Server) swiftGroupProxy(ctx context.Context, i store.Identity, group store.Repository, id swiftpkg.Identity, force bool) (store.Repository, error) {
	proxies, err := s.DB.SwiftGroupProxies(ctx, i, group.Name, id, group.SourceRevision)
	if err != nil {
		return store.Repository{}, err
	}
	for _, proxy := range proxies {
		_, err := s.resolveProxy(ctx, i, proxy, store.SwiftProxyCatalogPath(id), force)
		if err == nil {
			return proxy, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return store.Repository{}, err
		}
	}
	return store.Repository{}, store.ErrNotFound
}

// errSwiftSignaturePolicy withholds a release the holding repository's
// current signature policy does not admit.
var errSwiftSignaturePolicy = errors.New("swift release not admitted by the signature policy")

// respondSwift answers a release read, naming an unmet signature policy.
func respondSwift(w http.ResponseWriter, err error) {
	if errors.Is(err, errSwiftSignaturePolicy) {
		fail(w, http.StatusForbidden, "swift_signature_policy_unsatisfied", "This release is unsigned or its signature no longer verifies under the repository's trusted roots.")
		return
	}
	respondErr(w, err)
}

func (s *Server) swiftReleaseMetadata(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, id swiftpkg.Identity, version string) {
	resolved, release, err := s.swiftRelease(r.Context(), i, repo, id, version, forceRefresh(r))
	if err != nil {
		respondSwift(w, err)
		return
	}
	metadata := any(map[string]any{})
	if release.Metadata != nil {
		metadata = release.Metadata
	}
	archive := map[string]any{"name": "source-archive", "type": "application/zip", "checksum": resolved.artifact.Digest}
	if release.Signature != nil {
		archive["signing"] = map[string]string{"signatureBase64Encoded": base64.StdEncoding.EncodeToString(release.Signature.Archive), "signatureFormat": release.Signature.Format}
	}
	s.writeSwiftJSON(w, r, map[string]any{
		"id": release.ID, "version": release.Version, "metadata": metadata,
		"resources": []map[string]any{archive},
		// Whole seconds: SwiftPM reads this with Foundation's iso8601
		// strategy, which refuses a fraction on macOS 15 and earlier.
		"publishedAt": resolved.artifact.Created.UTC().Format(time.RFC3339),
	})
}

func (s *Server) swiftManifest(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, id swiftpkg.Identity, version string) {
	_, release, err := s.swiftRelease(r.Context(), i, repo, id, version, forceRefresh(r))
	if err != nil {
		respondSwift(w, err)
		return
	}
	wanted := r.URL.Query().Get("swift-version")
	index := slices.IndexFunc(release.Manifests, func(m swiftpkg.Manifest) bool { return m.SwiftVersion == wanted })
	if index < 0 {
		// A client asking for a language-specific manifest that was not
		// published is redirected to the primary manifest.
		if wanted != "" {
			http.Redirect(w, r, s.swiftBase(repo)+id.Scope+"/"+id.Name+"/"+version+"/Package.swift", http.StatusSeeOther)
			return
		}
		respondErr(w, store.ErrNotFound)
		return
	}
	manifest := release.Manifests[index]
	if wanted == "" {
		var links []string
		for _, alternate := range release.Manifests[1:] {
			links = append(links, `<`+s.swiftBase(repo)+id.Scope+"/"+id.Name+"/"+version+`/Package.swift?swift-version=`+alternate.SwiftVersion+
				`>; rel="alternate"; filename="`+alternate.File()+`"; swift-tools-version="`+alternate.ToolsVersion+`"`)
		}
		if len(links) > 0 {
			w.Header().Set("Link", strings.Join(links, ", "))
		}
	}
	w.Header().Set("Content-Type", "text/x-swift")
	w.Header().Set("Content-Disposition", `attachment; filename="`+manifest.File()+`"`)
	w.Header().Set("Cache-Control", "private, no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, manifest.Content)
	}
}

func (s *Server) swiftArchive(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, id swiftpkg.Identity, version string) {
	resolved, release, err := s.swiftRelease(r.Context(), i, repo, id, version, forceRefresh(r))
	if err != nil {
		respondSwift(w, err)
		return
	}
	if release.Signature != nil {
		w.Header().Set("X-Swift-Package-Signature-Format", release.Signature.Format)
		w.Header().Set("X-Swift-Package-Signature", base64.StdEncoding.EncodeToString(release.Signature.Archive))
	}
	if sum, err := hex.DecodeString(resolved.artifact.Digest); err == nil {
		w.Header().Set("Digest", "sha-256="+base64.StdEncoding.EncodeToString(sum))
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+id.Name+"-"+version+`.zip"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// publishSwift accepts the stock multipart publication. The archive is staged
// and synced before inspection; a signed release is verified under the
// repository's signature policy (swiftPublicationSignature).
func (s *Server) publishSwift(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, id swiftpkg.Identity, version string) {
	if !swiftpkg.ValidVersion(version) {
		fail(w, 400, "invalid_swift_version", "Publish a strict SemVer 2 version such as 1.2.0.")
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" || params["boundary"] == "" {
		fail(w, 415, "invalid_swift_publication", "Publish with swift package-registry publish (multipart/form-data).")
		return
	}
	if r.ContentLength > swiftpkg.MaxArchiveBytes+2*swiftpkg.MaxMetadataBytes {
		fail(w, 413, "swift_archive_budget", "Reduce the source archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	reader := multipart.NewReader(http.MaxBytesReader(w, r.Body, swiftpkg.MaxArchiveBytes+2*swiftpkg.MaxMetadataBytes), params["boundary"])
	var archive *store.Artifact
	var metadata *swiftpkg.Metadata
	var metadataRaw, archiveSignature, metadataSignature []byte
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.swiftPublicationError(w, err)
			return
		}
		switch part.FormName() {
		case "source-archive":
			if archive != nil {
				fail(w, 400, "invalid_swift_publication", "Send exactly one source-archive part.")
				return
			}
			object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(part, swiftpkg.MaxArchiveBytes+1), "", -1)
			if err != nil {
				s.swiftPublicationError(w, err)
				return
			}
			if object.Size > swiftpkg.MaxArchiveBytes {
				fail(w, 413, "swift_archive_budget", "Reduce the source archive within the upload limit.")
				return
			}
			archive = &store.Artifact{Digest: object.Digest, Size: object.Size}
		case "metadata":
			raw, err := io.ReadAll(io.LimitReader(part, swiftpkg.MaxMetadataBytes+1))
			if err != nil {
				s.swiftPublicationError(w, err)
				return
			}
			parsed, err := swiftpkg.ParseMetadata(raw)
			if err != nil || metadata != nil {
				fail(w, 422, "invalid_swift_metadata", "Supply bounded release metadata JSON with HTTP(S) links and no embedded credentials.")
				return
			}
			metadata, metadataRaw = &parsed, raw
		case "source-archive-signature", "metadata-signature":
			raw, err := io.ReadAll(io.LimitReader(part, crypt.MaxCMSBytes+1))
			if err != nil {
				s.swiftPublicationError(w, err)
				return
			}
			target := &archiveSignature
			if part.FormName() == "metadata-signature" {
				target = &metadataSignature
			}
			if len(raw) == 0 || len(raw) > crypt.MaxCMSBytes || *target != nil {
				fail(w, 422, "invalid_swift_signature", "Send at most one bounded detached signature for the source archive and one for the metadata.")
				return
			}
			*target = raw
		default:
			fail(w, 400, "invalid_swift_publication", "Send only source-archive, metadata and their signature parts.")
			return
		}
	}
	if archive == nil {
		fail(w, 400, "invalid_swift_publication", "Include the source-archive part.")
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, archive.Digest, archive.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	manifests, err := swiftpkg.Inspect(ctx, file, archive.Size)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if errors.Is(err, swiftpkg.ErrPackage) {
		fail(w, 422, "invalid_swift_archive", "Publish a bounded zip with one root directory containing Package.swift with a swift-tools-version line.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	signature, ok := swiftPublicationSignature(w, repo, r.Header.Get("X-Swift-Package-Signature-Format"), archive.Digest, archiveSignature, metadataRaw, metadataSignature, manifests)
	if !ok {
		return
	}
	encoded, err := json.Marshal(store.SwiftRelease{ID: id.String(), Version: version, Manifests: manifests, Metadata: metadata, Validated: true, Signature: signature}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	archive.Path, archive.MediaType, archive.Metadata = swiftpkg.ArchivePath(id, version), store.SwiftMedia, encoded
	if err := s.DB.PublishSwift(ctx, i, repo.Name, *archive); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Location", s.swiftBase(repo)+id.Scope+"/"+id.Name+"/"+version)
	w.Header().Set("X-Checksum-Sha256", archive.Digest)
	w.WriteHeader(http.StatusCreated)
}

// swiftPublicationSignature applies the repository's signature policy to a
// publication. A signed release must name cms-1.0.0 and verify under the
// policy's roots: the source archive, the metadata when sent and every
// manifest, each by the archive's signer. An unsigned release is refused
// when the policy requires signatures; without roots, a signed release is
// refused rather than stored unverified.
func swiftPublicationSignature(w http.ResponseWriter, repo store.Repository, format, archiveDigest string, archiveSignature, metadataRaw, metadataSignature []byte, manifests []swiftpkg.Manifest) (*store.SwiftSignature, bool) {
	policy := repo.Settings.SignaturePolicy
	if format == "" && archiveSignature == nil && metadataSignature == nil {
		if policy != nil && policy.RequireSigned {
			fail(w, 422, "swift_signature_required", "This repository accepts only signed releases: publish with --signing-identity, or --private-key-path and --cert-chain-paths.")
			return nil, false
		}
		return nil, true
	}
	if format != swiftpkg.SignatureFormat || archiveSignature == nil || (metadataRaw != nil) != (metadataSignature != nil) {
		fail(w, 422, "invalid_swift_signature", "Sign with X-Swift-Package-Signature-Format: cms-1.0.0, sending source-archive-signature, and metadata-signature with metadata.")
		return nil, false
	}
	if policy == nil || len(policy.SwiftCertificates) == 0 {
		fail(w, 422, "swift_signature_untrusted", "Set the repository's signature policy with your publisher root certificate before publishing signed releases.")
		return nil, false
	}
	now := time.Now().UTC()
	signer, err := crypt.VerifyDetachedCMS(archiveSignature, archiveDigest, policy.SwiftCertificates, now)
	if err != nil {
		fail(w, 422, "swift_signature_invalid", "The source archive signature must verify under the repository's trusted roots with a code signing certificate.")
		return nil, false
	}
	if metadataSignature != nil && !swiftSignedBy(metadataSignature, metadataRaw, policy.SwiftCertificates, now, signer.Fingerprint) {
		fail(w, 422, "swift_signature_invalid", "The metadata signature must verify, by the source archive's signer.")
		return nil, false
	}
	if !swiftManifestsSignedBy(manifests, policy.SwiftCertificates, now, signer.Fingerprint) {
		fail(w, 422, "swift_signature_invalid", "Every manifest of a signed release must carry a signature by the source archive's signer.")
		return nil, false
	}
	return &store.SwiftSignature{Format: swiftpkg.SignatureFormat, Archive: archiveSignature, Signer: signer.Subject, Fingerprint: signer.Fingerprint, VerifiedAt: now}, true
}

// swiftSignedBy reports whether a detached signature over content verifies
// under the roots and was made by the certificate with this fingerprint.
func swiftSignedBy(signature, content []byte, roots []string, at time.Time, fingerprint string) bool {
	verified, err := crypt.VerifyDetachedCMS(signature, crypt.Digest(content), roots, at)
	return err == nil && verified.Fingerprint == fingerprint
}

// swiftManifestsSignedBy reports whether every manifest carries its embedded
// cms-1.0.0 signature by the certificate with this fingerprint, as SwiftPM
// requires of a signed release.
func swiftManifestsSignedBy(manifests []swiftpkg.Manifest, roots []string, at time.Time, fingerprint string) bool {
	for _, manifest := range manifests {
		content, format, signature, found, err := swiftpkg.ManifestSignature(manifest.Content)
		if err != nil || !found || format != swiftpkg.SignatureFormat || !swiftSignedBy(signature, []byte(content), roots, at, fingerprint) {
			return false
		}
	}
	return true
}

func (s *Server) swiftPublicationError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, 413, "swift_archive_budget", "Reduce the source archive within the upload limit.")
		return
	}
	if errors.Is(err, multipart.ErrMessageTooLarge) || strings.Contains(err.Error(), "multipart") {
		fail(w, 400, "invalid_swift_publication", "Publish with swift package-registry publish (multipart/form-data).")
		return
	}
	respondErr(w, err)
}
