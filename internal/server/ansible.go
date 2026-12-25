// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/Masterminds/semver/v3"
)

const (
	ansibleUploadTimeout = 10 * time.Minute
	ansibleUploadParts   = 8
	ansibleUploadField   = 4096
	// Base64 with its line breaks takes at most eleven bytes for eight.
	ansibleUploadBytes = galaxy.MaxArchiveBytes/8*11 + 1<<20
	ansibleTimeLayout  = "2006-01-02T15:04:05.000000Z"
)

// ansibleProtocolResponse marks a Galaxy API request, whose errors are
// {"errors":[{"code","detail","title"}]}, which ansible-galaxy prints.
type ansibleProtocolResponse struct{ http.ResponseWriter }

func (w ansibleProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w ansibleProtocolResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

// ansible serves the Galaxy v3 API subset ansible-galaxy uses, for a hosted
// repository at /ansible/REPOSITORY/: collection publication, version
// listings, version metadata and artifact downloads.
func (s *Server) ansible(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	base := "/ansible/" + repo.Name + "/"
	p = strings.TrimSuffix(p, "/")
	if repo.Mode == "proxy" {
		s.ansibleProxy(w, r, i, repo, base, p)
		return
	}
	if repo.Mode == "group" {
		s.ansibleGroup(w, r, i, repo, base, p)
		return
	}
	if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if p == "v3/artifacts/collections" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(w, 405, "method_not_allowed", "Publish a collection with ansible-galaxy collection publish.")
			return
		}
		s.ansiblePublish(w, r, i, repo, base)
		return
	}
	if p == ansibleSigningKeyURL || strings.HasPrefix(p, ansibleSignatureURL) {
		s.ansibleSigning(w, r, i, repo, p)
		return
	}
	if namespace, name, version, ok := galaxy.ParseRolePath(p); ok && r.Method == http.MethodPut {
		s.publishAnsibleRole(w, r, i, repo, namespace, name, version)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the repository with GET; publish with ansible-galaxy collection publish.")
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "" || p == "api":
		writeJSON(w, http.StatusOK, map[string]any{"available_versions": map[string]string{"v1": "v1/", "v3": "v3/"}, "current_version": "v3",
			"description": "cratectl hosted Ansible collections and roles"})
	case strings.TrimSuffix(p, "/") == "v1/roles":
		s.ansibleRoleSearch(w, r, i, repo, base)
	case (len(parts) == 4 || len(parts) == 5 && parts[4] == "") && parts[0] == "v1" && parts[1] == "roles" && parts[3] == "versions":
		s.ansibleRoleVersionList(w, r, i, repo, parts[2])
	case len(parts) == 4 && parts[0] == "v3" && parts[1] == "imports" && parts[2] == "collections":
		s.ansibleImportTask(w, r, i, repo, parts[3])
	case p == "v3/collections":
		s.ansibleCollectionList(w, r, i, repo, base)
	case len(parts) >= 4 && parts[0] == "v3" && parts[1] == "collections":
		namespace, name := parts[2], parts[3]
		if !galaxy.ValidName(namespace) || !galaxy.ValidName(name) {
			respondErr(w, store.ErrNotFound)
			return
		}
		versions, err := s.ansibleVersions(r.Context(), i, repo, namespace, name)
		if err != nil {
			respondErr(w, err)
			return
		}
		switch {
		case len(parts) == 4:
			writeJSON(w, http.StatusOK, ansibleCollectionJSON(base, versions))
		case len(parts) == 5 && parts[4] == "versions":
			out := make([]map[string]any, 0, len(versions))
			for _, v := range versions {
				out = append(out, map[string]any{"version": v.Collection.Version, "href": ansibleVersionHref(base, v), "created_at": v.Created.UTC().Format(ansibleTimeLayout),
					"updated_at": v.Created.UTC().Format(ansibleTimeLayout)})
			}
			writeJSON(w, http.StatusOK, map[string]any{"meta": map[string]int{"count": len(out)}, "links": map[string]any{"first": nil, "previous": nil, "next": nil, "last": nil}, "data": out})
		case len(parts) == 6 && parts[4] == "versions":
			for _, v := range versions {
				if v.Collection.Version == parts[5] {
					out := s.ansibleVersionJSON(base, v)
					signatures, err := s.ansibleSignatures(r.Context(), i, repo, v)
					if err != nil {
						respondErr(w, err)
						return
					}
					out["signatures"] = signatures
					writeJSON(w, http.StatusOK, out)
					return
				}
			}
			respondErr(w, store.ErrNotFound)
		default:
			respondErr(w, store.ErrNotFound)
		}
	case len(parts) == 2 && parts[0] == "download":
		namespace, name, version, ok := galaxy.ParseFileName(parts[1])
		if !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		resolved, err := s.resolve(r.Context(), i, repo, galaxy.ArtifactPath(namespace, name, version), false)
		if err == nil {
			_, err = store.ValidateAnsibleArtifact(resolved.artifact)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// ansibleVersions lists one collection's consumable versions, newest first.
func (s *Server) ansibleVersions(ctx context.Context, i store.Identity, repo store.Repository, namespace, name string) ([]store.AnsibleEntry, error) {
	entries, err := s.DB.AnsibleCollections(ctx, i, repo.Name, galaxy.Directory+namespace+"-"+name+"-", s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(entries, func(e store.AnsibleEntry) bool {
		return e.Collection.Namespace != namespace || e.Collection.Name != name
	})
	if len(entries) == 0 {
		return nil, store.ErrNotFound
	}
	ansibleSort(entries)
	return entries, nil
}

func ansibleSort(entries []store.AnsibleEntry) {
	slices.SortFunc(entries, func(a, b store.AnsibleEntry) int {
		return semver.MustParse(b.Collection.Version).Compare(semver.MustParse(a.Collection.Version))
	})
}

func ansibleVersionHref(base string, v store.AnsibleEntry) string {
	return base + "v3/collections/" + v.Collection.Namespace + "/" + v.Collection.Name + "/versions/" + v.Collection.Version + "/"
}

// ansibleCollectionJSON describes a collection from its versions, newest
// first. Its updated_at changes whenever the consumable versions change, so
// clients' response caches are refreshed.
func ansibleCollectionJSON(base string, versions []store.AnsibleEntry) map[string]any {
	newest, oldest, updated := versions[0], versions[0].Created, versions[0].Created
	for _, v := range versions {
		if v.Created.After(updated) {
			updated = v.Created
		}
		if v.Created.Before(oldest) {
			oldest = v.Created
		}
	}
	// The modification marker also covers withdrawals: it names the versions.
	marker := updated.UTC().Format(ansibleTimeLayout)
	for _, v := range versions {
		marker += "," + v.Collection.Version
	}
	c := newest.Collection
	return map[string]any{"namespace": c.Namespace, "name": c.Name, "href": base + "v3/collections/" + c.Namespace + "/" + c.Name + "/",
		"created_at": oldest.UTC().Format(ansibleTimeLayout), "updated_at": marker, "deprecated": false,
		"versions_url":    base + "v3/collections/" + c.Namespace + "/" + c.Name + "/versions/",
		"highest_version": map[string]string{"version": c.Version, "href": ansibleVersionHref(base, newest)}}
}

// ansibleVersionJSON gives a complete download_url, as public Galaxy does:
// ansible-core before the pinned release cannot follow a path alone.
func (s *Server) ansibleVersionJSON(base string, v store.AnsibleEntry) map[string]any {
	c := v.Collection
	file := galaxy.FileName(c.Namespace, c.Name, c.Version)
	return map[string]any{"namespace": map[string]string{"name": c.Namespace}, "collection": map[string]string{"name": c.Name},
		"name": c.Name, "version": c.Version, "href": ansibleVersionHref(base, v), "download_url": s.url(base + "download/" + file),
		"artifact":   map[string]any{"filename": file, "sha256": v.Digest, "size": v.Size},
		"metadata":   map[string]any{"dependencies": c.Dependencies, "description": c.Description},
		"signatures": []any{}, "created_at": v.Created.UTC().Format(ansibleTimeLayout), "updated_at": v.Created.UTC().Format(ansibleTimeLayout)}
}

// ansibleCollectionList answers GET v3/collections/, optionally filtered by
// namespace, with each collection's highest consumable version.
func (s *Server) ansibleCollectionList(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base string) {
	prefix := galaxy.Directory
	if namespace := r.URL.Query().Get("namespace"); namespace != "" {
		if !galaxy.ValidName(namespace) {
			fail(w, 400, "invalid_namespace", "Filter by a valid collection namespace.")
			return
		}
		prefix += namespace + "-"
	}
	entries, err := s.DB.AnsibleCollections(r.Context(), i, repo.Name, prefix, s.NativeVersionLimit)
	if err != nil {
		respondErr(w, err)
		return
	}
	grouped := map[[2]string][]store.AnsibleEntry{}
	for _, e := range entries {
		key := [2]string{e.Collection.Namespace, e.Collection.Name}
		grouped[key] = append(grouped[key], e)
	}
	keys := make([][2]string, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[0]+"."+a[1], b[0]+"."+b[1]) })
	out := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		versions := grouped[key]
		ansibleSort(versions)
		out = append(out, ansibleCollectionJSON(base, versions))
	}
	writeJSON(w, http.StatusOK, map[string]any{"meta": map[string]int{"count": len(out)}, "links": map[string]any{"first": nil, "previous": nil, "next": nil, "last": nil}, "data": out})
}

// ansibleImportTask reports the import a publication started. Imports are
// synchronous, so a task is complete once its version is stored; the task ID
// names the version as NAMESPACE.NAME.VERSION.
func (s *Server) ansibleImportTask(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, task string) {
	namespace, rest, _ := strings.Cut(task, ".")
	name, version, _ := strings.Cut(rest, ".")
	if !galaxy.ValidName(namespace) || !galaxy.ValidName(name) || !galaxy.ValidVersion(version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	now := time.Now().UTC().Format(ansibleTimeLayout)
	if _, err := s.DB.ArtifactForPublication(r.Context(), i, repo.Name, galaxy.ArtifactPath(namespace, name, version)); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			respondErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": task, "state": "failed", "finished_at": now, "messages": []any{},
			"error": map[string]string{"code": "not_found", "description": "No collection version was imported for this task."}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": task, "state": "completed", "finished_at": now, "messages": []any{}})
}

// decodedPart reads a part in the encoding its header names. ansible-core
// sent collection files as base64 for years, and earlier releases still do.
func decodedPart(part *multipart.Part) (io.Reader, bool) {
	switch strings.ToLower(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding"))) {
	case "", "binary", "8bit", "7bit":
		return part, true
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, part), true
	}
	return nil, false
}

// ansiblePublish stages the multipart collection artifact, checks the
// client's SHA-256, inspects it and commits it, then answers with its import
// task as Galaxy does.
func (s *Server) ansiblePublish(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base string) {
	invalid := func() {
		fail(w, 400, "invalid_collection_upload", "Upload one collection artifact as the file field, with its sha256, as ansible-galaxy collection publish does.")
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" {
		invalid()
		return
	}
	if r.ContentLength > ansibleUploadBytes {
		fail(w, 413, "collection_upload_budget", "Reduce the collection artifact within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ansibleUploadTimeout)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, ansibleUploadBytes)
	reader, err := r.MultipartReader()
	if err != nil {
		invalid()
		return
	}
	var object blob.Object
	var claimed string
	staged := false
	for parts := 0; ; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || parts == ansibleUploadParts {
			invalid()
			return
		}
		switch part.FormName() {
		case "file":
			if staged {
				invalid()
				return
			}
			content, ok := decodedPart(part)
			if !ok {
				invalid()
				return
			}
			object, err = s.Blobs.Put(ctx, i.Tenant, io.LimitReader(content, galaxy.MaxArchiveBytes+1), "", -1)
			var tooLarge *http.MaxBytesError
			var corrupt base64.CorruptInputError
			switch {
			case errors.As(err, &corrupt):
				invalid()
				return
			case errors.As(err, &tooLarge), errors.Is(err, blob.ErrLimit):
				fail(w, 413, "collection_upload_budget", "Reduce the collection artifact within the upload limit.")
				return
			case err != nil:
				respondErr(w, err)
				return
			}
			staged = true
		case "sha256":
			value, err := io.ReadAll(io.LimitReader(part, ansibleUploadField+1))
			if err != nil || len(value) > ansibleUploadField {
				invalid()
				return
			}
			claimed = strings.TrimSpace(string(value))
		default:
			if _, err := io.Copy(io.Discard, io.LimitReader(part, ansibleUploadField+1)); err != nil {
				invalid()
				return
			}
		}
	}
	if !staged || object.Size > galaxy.MaxArchiveBytes {
		invalid()
		return
	}
	if claimed != "" && claimed != object.Digest {
		fail(w, 400, "collection_checksum_mismatch", "The uploaded artifact does not match its sha256 field; publish it again.")
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	defer file.Close()
	collection, err := galaxy.Inspect(ctx, file, object.Size)
	if err != nil {
		fail(w, 422, "invalid_collection", "Publish an artifact built by ansible-galaxy collection build: MANIFEST.json and FILES.json must describe every member with its SHA-256, and members must be contained regular files, directories or relative symlinks.")
		return
	}
	metadata, err := json.Marshal(store.AnsibleCollection{Collection: collection, Validated: true}, json.Deterministic(true))
	if err == nil {
		err = s.DB.PublishAnsibleCollection(ctx, i, repo.Name, store.Artifact{Path: galaxy.ArtifactPath(collection.Namespace, collection.Name, collection.Version),
			Digest: object.Digest, Size: object.Size, MediaType: store.AnsibleCollectionMedia, Metadata: metadata})
	}
	if errors.Is(err, store.ErrConflict) {
		fail(w, 409, "collection_version_exists", "This collection version already holds different bytes. Publish a new version.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"task": base + "v3/imports/collections/" + collection.Namespace + "." + collection.Name + "." + collection.Version + "/"})
}

// The repository key and collection signatures are managed under these
// paths of a hosted repository (ADR 0090).
const (
	ansibleSigningKeyURL = "cratectl/signing-key.asc"
	ansibleSignatureURL  = "cratectl/signatures/"
)

// ansibleSigning publishes (PUT, administrators) or reads (GET) the
// repository's OpenPGP key, and publishes a detached signature of a
// version's MANIFEST.json at cratectl/signatures/FILE.tar.gz.asc. cratectl
// never signs: a signature is kept only when it verifies the version's
// current MANIFEST.json with the published key.
func (s *Server) ansibleSigning(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if p == ansibleSigningKeyURL && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		a, err := s.DB.AnsibleSigningFile(r.Context(), i, repo.Name, store.AnsibleSigningKeyPath)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: repo})
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		fail(w, 405, "method_not_allowed", "Publish the repository key or a collection signature with PUT; download the key with GET.")
		return
	}
	limit := int64(crypt.MaxOpenPGPKeyBytes)
	if p != ansibleSigningKeyURL {
		limit = crypt.MaxOpenPGPSignatureBytes
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		fail(w, 413, "signing_budget", "Send an armored OpenPGP public key or detached signature within the size limit.")
		return
	}
	var a store.Artifact
	if p == ansibleSigningKeyURL {
		id, err := crypt.OpenPGPKeyID(body)
		if err != nil {
			fail(w, 422, "invalid_signing_key", "Send the repository's armored OpenPGP public key.")
			return
		}
		metadata, _ := json.Marshal(store.AnsibleSigningKey{KeyID: id, Validated: true}, json.Deterministic(true))
		a = store.Artifact{Path: store.AnsibleSigningKeyPath, MediaType: store.AnsibleSigningKeyMedia, Metadata: metadata}
	} else {
		file, ok := strings.CutSuffix(strings.TrimPrefix(p, ansibleSignatureURL), ".asc")
		namespace, name, version, parsed := galaxy.ParseFileName(file)
		if !ok || !parsed {
			respondErr(w, store.ErrNotFound)
			return
		}
		keyArtifact, err := s.DB.AnsibleSigningFile(r.Context(), i, repo.Name, store.AnsibleSigningKeyPath)
		if errors.Is(err, store.ErrNotFound) {
			fail(w, 409, "signing_key_missing", "Publish the repository's signing key before its signatures.")
			return
		}
		var key store.AnsibleSigningKey
		var armoredKey []byte
		if err == nil {
			err = json.Unmarshal(keyArtifact.Metadata, &key)
		}
		if err == nil {
			armoredKey, err = s.readSmallArtifact(r.Context(), i.Tenant, keyArtifact, crypt.MaxOpenPGPKeyBytes)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		resolved, err := s.resolve(r.Context(), i, repo, galaxy.ArtifactPath(namespace, name, version), false)
		if err != nil {
			respondErr(w, err)
			return
		}
		archive, err := s.Blobs.OpenVerified(r.Context(), i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
		if err != nil {
			respondErr(w, err)
			return
		}
		_, manifest, err := galaxy.Manifest(r.Context(), archive, resolved.artifact.Size)
		archive.Close()
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		signer, err := crypt.VerifyOpenPGPDetached(armoredKey, body, manifest)
		if err != nil || signer != key.KeyID {
			fail(w, 422, "invalid_signature", "Sign this version's MANIFEST.json with the repository's published key (gpg --armor --detach-sign).")
			return
		}
		metadata, _ := json.Marshal(store.AnsibleSignature{Collection: resolved.artifact.Digest, Manifest: crypt.Digest(manifest), KeyID: signer, Validated: true}, json.Deterministic(true))
		a = store.Artifact{Path: store.AnsibleSignaturePath(namespace, name, version), MediaType: store.AnsibleSignatureMedia, Metadata: metadata}
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(body), "", int64(len(body)))
	if err != nil {
		respondErr(w, err)
		return
	}
	a.Digest, a.Size = object.Digest, object.Size
	if err := s.DB.PublishAnsibleSigning(r.Context(), i, repo.Name, a); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// ansibleSignatures lists a version's signature for the Galaxy API, served
// only while it is consumable, bound to the version's current archive and
// verified by the repository's current key.
func (s *Server) ansibleSignatures(ctx context.Context, i store.Identity, repo store.Repository, v store.AnsibleEntry) ([]map[string]any, error) {
	none := []map[string]any{}
	c := v.Collection
	sigArtifact, err := s.DB.AnsibleSigningFile(ctx, i, repo.Name, store.AnsibleSignaturePath(c.Namespace, c.Name, c.Version))
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDenied) || errors.Is(err, store.ErrDeleted) {
		return none, nil
	}
	if err != nil {
		return nil, err
	}
	keyArtifact, err := s.DB.AnsibleSigningFile(ctx, i, repo.Name, store.AnsibleSigningKeyPath)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDenied) || errors.Is(err, store.ErrDeleted) {
		return none, nil
	}
	if err != nil {
		return nil, err
	}
	var sig store.AnsibleSignature
	var key store.AnsibleSigningKey
	if json.Unmarshal(sigArtifact.Metadata, &sig) != nil || json.Unmarshal(keyArtifact.Metadata, &key) != nil || sig.Collection != v.Digest || sig.KeyID != key.KeyID {
		return none, nil
	}
	armored, err := s.readSmallArtifact(ctx, i.Tenant, sigArtifact, crypt.MaxOpenPGPSignatureBytes)
	if err != nil {
		return nil, err
	}
	return []map[string]any{{"signature": string(armored), "pubkey_fingerprint": key.KeyID, "signing_service": nil}}, nil
}

// Hosted Ansible roles (ADR 0090): ansible-galaxy role install reads Galaxy's
// v1 role API and downloads each version from its download_url, without
// sending its token, so that URL carries a sealed, expiring download grant.
const (
	ansibleRoleGrantScope    = "ansible-role-download"
	ansibleRoleGrantLifetime = 10 * time.Minute
)

// publishAnsibleRole stores a role archive at roles/NS/NAME/VERSION.tar.gz,
// inspected as an installable role without extracting it.
func (s *Server) publishAnsibleRole(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, namespace, name, version string) {
	if r.ContentLength > galaxy.MaxArchiveBytes {
		fail(w, 413, "role_budget", "Reduce the role archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, galaxy.MaxArchiveBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "role_budget", "Reduce the role archive within the upload limit.")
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
	err = galaxy.InspectRole(ctx, file, object.Size)
	file.Close()
	if errors.Is(err, galaxy.ErrRole) {
		fail(w, 400, "invalid_role", "Upload a gzip tar of regular files, directories and links inside the role, holding meta/main.yml at its root or under one top-level directory.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	metadata, _ := json.Marshal(store.AnsibleRole{Namespace: namespace, Name: name, Version: version, Validated: true}, json.Deterministic(true))
	if err := s.DB.PublishAnsibleRole(ctx, i, repo.Name, store.Artifact{Path: galaxy.RolePath(namespace, name, version), Digest: object.Digest,
		Size: object.Size, MediaType: store.AnsibleCollectionMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// ansibleRoleVersions lists a role's consumable versions, newest first.
func (s *Server) ansibleRoleVersions(r *http.Request, i store.Identity, repo store.Repository, namespace, name string) ([]store.AnsibleRoleEntry, error) {
	entries, err := s.DB.AnsibleRoleVersions(r.Context(), i, repo.Name, namespace, name, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b store.AnsibleRoleEntry) int {
		left, _ := semver.StrictNewVersion(a.Role.Version)
		right, _ := semver.StrictNewVersion(b.Role.Version)
		if left == nil || right == nil {
			return strings.Compare(b.Role.Version, a.Role.Version)
		}
		return right.Compare(left)
	})
	return entries, nil
}

// ansibleRoleSearch answers v1/roles/?owner__username=NS&name=NAME, the
// lookup ansible-galaxy role install makes.
func (s *Server) ansibleRoleSearch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base string) {
	// ansible-galaxy joins the query as a path segment, so it ends in "/".
	namespace, name := r.URL.Query().Get("owner__username"), strings.TrimSuffix(r.URL.Query().Get("name"), "/")
	results := []map[string]any{}
	if galaxy.ValidName(namespace) && galaxy.ValidRoleName(name) {
		entries, err := s.ansibleRoleVersions(r, i, repo, namespace, name)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			respondErr(w, err)
			return
		}
		if len(entries) > 0 {
			versions := make([]map[string]string, 0, len(entries))
			for _, e := range entries {
				versions = append(versions, map[string]string{"name": e.Role.Version, "release_date": e.Created.UTC().Format(ansibleTimeLayout)})
			}
			id := namespace + "." + name
			// No github_user or github_repo: a client given no download_url
			// must not fall back to GitHub.
			results = append(results, map[string]any{"id": id, "name": name, "namespace": namespace, "username": namespace, "role_type": "ANS",
				"summary_fields": map[string]any{"namespace": map[string]string{"name": namespace}, "versions": versions},
				"related":        map[string]string{"versions": base + "v1/roles/" + id + "/versions/"}})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(results), "next": nil, "next_link": nil, "previous": nil, "results": results})
}

// ansibleRoleVersionList answers v1/roles/NS.NAME/versions/ with each
// version's download_url: a grant for this caller, redeemed under the
// repository's policy when the archive is fetched.
func (s *Server) ansibleRoleVersionList(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, id string) {
	namespace, name, ok := strings.Cut(id, ".")
	if !ok || !galaxy.ValidName(namespace) || !galaxy.ValidRoleName(name) {
		respondErr(w, store.ErrNotFound)
		return
	}
	entries, err := s.ansibleRoleVersions(r, i, repo, namespace, name)
	if err != nil {
		respondErr(w, err)
		return
	}
	results := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		path := galaxy.RolePath(namespace, name, e.Role.Version)
		grant, err := s.PaginationKey.SealGrant(ansibleRoleGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name, path, e.Digest},
			time.Now().Add(ansibleRoleGrantLifetime))
		if err != nil {
			fail(w, 503, "ansible_grant_unavailable", "Configure the shared pagination key so download grants can be issued.")
			return
		}
		results = append(results, map[string]any{"name": e.Role.Version, "version": e.Role.Version, "release_date": e.Created.UTC().Format(ansibleTimeLayout),
			"download_url": s.url("/ansible/_grant/" + grant + "/" + namespace + "." + name + "-" + e.Role.Version + ".tar.gz")})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"count": len(results), "next": nil, "next_link": nil, "previous": nil, "results": results})
}

// serveAnsibleRoleGrant redeems a role download grant. The sealed identity is
// checked again by every store read, so revocation, current denial,
// lifecycle and grants apply at redemption, and the digest must still match.
func (s *Server) serveAnsibleRoleGrant(w http.ResponseWriter, r *http.Request, rest string) {
	token, _, ok := strings.Cut(rest, "/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Download the role with GET.")
		return
	}
	fields, err := s.PaginationKey.OpenGrant(ansibleRoleGrantScope, token, time.Now())
	if !ok || err != nil || len(fields) != 7 {
		fail(w, 404, "not_found", "Request a new download location from the repository.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3]}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved, err := s.resolve(r.Context(), i, repo, fields[5], false)
	if err == nil {
		if _, verr := store.ValidateAnsibleRoleArtifact(resolved.artifact); verr != nil || resolved.artifact.Digest != fields[6] {
			err = store.ErrNotFound
		}
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.serveResolvedArtifact(w, r, i, resolved)
}
