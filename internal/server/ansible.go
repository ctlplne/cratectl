// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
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
	ansibleTimeLayout    = "2006-01-02T15:04:05.000000Z"
)

// ansibleProtocolResponse marks a Galaxy API request, whose errors are
// {"errors":[{"code","detail","title"}]}, which ansible-galaxy prints.
type ansibleProtocolResponse struct{ http.ResponseWriter }

func (w ansibleProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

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
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the repository with GET; publish with ansible-galaxy collection publish.")
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "" || p == "api":
		writeJSON(w, http.StatusOK, map[string]any{"available_versions": map[string]string{"v3": "v3/"}, "current_version": "v3",
			"description": "cratectl hosted Ansible collections"})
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
					out := ansibleVersionJSON(base, v)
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

func ansibleVersionJSON(base string, v store.AnsibleEntry) map[string]any {
	c := v.Collection
	file := galaxy.FileName(c.Namespace, c.Name, c.Version)
	return map[string]any{"namespace": map[string]string{"name": c.Namespace}, "collection": map[string]string{"name": c.Name},
		"name": c.Name, "version": c.Version, "href": ansibleVersionHref(base, v), "download_url": base + "download/" + file,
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
	if r.ContentLength > galaxy.MaxArchiveBytes+1<<20 {
		fail(w, 413, "collection_upload_budget", "Reduce the collection artifact within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ansibleUploadTimeout)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, galaxy.MaxArchiveBytes+1<<20)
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
			object, err = s.Blobs.Put(ctx, i.Tenant, io.LimitReader(part, galaxy.MaxArchiveBytes+1), "", -1)
			var tooLarge *http.MaxBytesError
			switch {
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
	metadata, err := json.Marshal(store.AnsibleCollection{Collection: collection, Validated: true})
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
		metadata, _ := json.Marshal(store.AnsibleSigningKey{KeyID: id, Validated: true})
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
		metadata, _ := json.Marshal(store.AnsibleSignature{Collection: resolved.artifact.Digest, Manifest: crypt.Digest(manifest), KeyID: signer, Validated: true})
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
