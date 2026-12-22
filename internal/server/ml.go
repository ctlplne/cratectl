// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/mlrepo"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	mlEndpoint = "/artifactory/api/machinelearning/"
	// mlUploadWindow bounds how long a started upload may commit.
	mlUploadWindow = 24 * time.Hour
)

// mlSelection is the file a machine learning read selected, so that admission
// can repeat the selection under current policy.
type mlSelection struct {
	repo       store.Repository
	entity     mlrepo.Entity
	slot, file string
}

// mlRepository serves the FrogML registry protocol (ADR 0234). A client
// starts an upload, stores each file below the paths it was given, commits a
// manifest, and reads the manifest and files back. The server keeps the bytes
// and never loads a model.
func (s *Server) mlRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	w.Header().Set("Cache-Control", "private, no-cache")
	if r.URL.RawQuery != "" {
		fail(w, 400, "invalid_ml_request", "Send machine learning repository requests without a query string.")
		return
	}
	if strings.HasPrefix(r.URL.Path, mlEndpoint) {
		s.mlAPI(w, r, i, repo, p)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/artifactory/api/") {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.mlUpload(w, r, i, repo, p)
	case http.MethodGet, http.MethodHead:
		e, rest, ok := mlrepo.ParseEntity(p)
		if !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		slot, file, isFile := strings.Cut(rest, "/")
		if !isFile {
			slot = ""
		}
		resolved, err := s.mlFile(r, i, repo, mlSelection{repo, e, slot, file})
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Read files with GET or HEAD and upload them with PUT.")
	}
}

func (s *Server) mlFile(r *http.Request, i store.Identity, repo store.Repository, target mlSelection) (resolvedArtifact, error) {
	if repo.Mode == "proxy" {
		return s.mlProxyFile(r.Context(), i, target, forceRefresh(r))
	}
	a, source, err := s.DB.MLFile(r.Context(), i, repo, target.entity, target.slot, target.file)
	return resolvedArtifact{artifact: a, source: source, ml: &target}, err
}

// mlAPI handles KIND/NAME/start-transaction[/VERSION] and
// KIND/entity-manifest/NAME/VERSION[/TRANSACTION].
func (s *Server) mlAPI(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	kind, rest, _ := strings.Cut(p, "/")
	if mlrepo.Kinds[kind] == "" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if target, ok := strings.CutPrefix(rest, "entity-manifest/"); ok {
		parts := strings.Split(target, "/")
		transaction := ""
		if r.Method == http.MethodPut && len(parts) > 2 {
			transaction, parts = parts[len(parts)-1], parts[:len(parts)-1]
		}
		if len(parts) < 2 {
			respondErr(w, store.ErrNotFound)
			return
		}
		e := mlrepo.Entity{Kind: kind, Name: strings.Join(parts[:len(parts)-1], "/"), Version: parts[len(parts)-1]}
		switch {
		case !e.Valid():
			respondErr(w, store.ErrNotFound)
		case r.Method == http.MethodPut:
			s.mlCommit(w, r, i, repo, e, transaction)
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			s.mlManifest(w, r, i, repo, e)
		default:
			fail(w, 405, "method_not_allowed", "Read a manifest with GET and commit one with PUT.")
		}
		return
	}
	name, version, versioned := strings.Cut(rest, "/start-transaction/")
	if !versioned {
		var ok bool
		if name, ok = strings.CutSuffix(rest, "/start-transaction"); !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
	}
	if r.Method != http.MethodPost {
		fail(w, 405, "method_not_allowed", "Start an upload with POST.")
		return
	}
	now := time.Now().UTC()
	if !versioned {
		version = now.Format("2006-01-02-15-04-05-") + strconv.Itoa(now.Nanosecond()/int(time.Millisecond))
	}
	e := mlrepo.Entity{Kind: kind, Name: name, Version: version}
	if !e.Valid() {
		fail(w, 400, "invalid_ml_coordinate", "Use letters, digits, dots, hyphens and underscores, up to 60 characters, for the namespace, name and version.")
		return
	}
	exists, err := s.DB.MLVersionExists(r.Context(), i, repo.Name, e)
	if err != nil {
		respondErr(w, err)
		return
	}
	if exists {
		fail(w, 409, "ml_version_exists", "This version is already published and cannot change. Publish a new version.")
		return
	}
	transaction := strconv.FormatInt(now.UnixMilli(), 10)
	base := e.Prefix() + "tmp/" + version + "/" + transaction + "/"
	writeJSON(w, http.StatusOK, map[string]string{"transactionId": transaction, "leadUploadPath": base, "filesUploadPath": base + "files",
		"dependenciesUploadPath": base + "dependencies", "codeUploadPath": base + "code"})
}

func openMLTransaction(id string) bool {
	ms, err := strconv.ParseInt(id, 10, 64)
	age := time.Since(time.UnixMilli(ms))
	return err == nil && strconv.FormatInt(ms, 10) == id && age > -5*time.Minute && age < mlUploadWindow
}

// mlUpload stores one file of a started upload. A checksum deploy succeeds
// only for bytes already uploaded to the same model or dataset here, so it
// cannot ask what another repository or tenant holds.
func (s *Server) mlUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	folder, rest, _ := strings.Cut(p, "/")
	kind, known := mlrepo.KindOf(folder)
	name, upload, found := strings.Cut(rest, "/tmp/")
	parts := strings.SplitN(upload, "/", 4)
	if !known || !found || len(parts) != 4 || !mlrepo.ValidSlot(parts[2]) || !mlrepo.ValidFile(parts[3]) {
		fail(w, 400, "invalid_ml_upload", "Start an upload and store its files below the returned paths. File names cannot contain a percent sign, question mark, number sign, semicolon or backslash.")
		return
	}
	e := mlrepo.Entity{Kind: kind, Name: name, Version: parts[0]}
	if !e.Valid() || !openMLTransaction(parts[1]) {
		fail(w, 409, "ml_upload_expired", "Start a new upload for this version.")
		return
	}
	declared := r.Header.Get("X-Checksum-Sha256")
	if len(r.Header.Values("X-Checksum-Sha256")) > 1 || declared != "" && !digestRule.MatchString(declared) {
		fail(w, 400, "invalid_checksum", "Supply one lowercase SHA-256 digest.")
		return
	}
	if strings.EqualFold(r.Header.Get("X-Checksum-Deploy"), "true") {
		exists := false
		if declared != "" {
			var err error
			if exists, err = s.DB.MLObjectExists(r.Context(), i, repo.Name, e, declared); err != nil && !errors.Is(err, store.ErrNotFound) {
				respondErr(w, err)
				return
			}
		}
		if !exists {
			fail(w, 404, "checksum_not_stored", "Upload the file's bytes.")
			return
		}
		w.Header().Set("X-Checksum-Sha256", declared)
		w.WriteHeader(http.StatusCreated)
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, r.Body, declared, r.ContentLength)
	if errors.Is(err, blob.ErrDigest) {
		fail(w, 422, "checksum_mismatch", "The uploaded bytes do not match the declared SHA-256.")
		return
	}
	if err == nil {
		err = s.DB.PublishMLObject(r.Context(), i, repo.Name, store.Artifact{Path: e.ObjectPath(object.Digest), Digest: object.Digest, Size: object.Size, MediaType: store.MLObjectMedia})
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

// mlCommit reads the client's two-part commit and publishes the version.
func (s *Server) mlCommit(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, e mlrepo.Entity, transaction string) {
	if !openMLTransaction(transaction) {
		fail(w, 409, "ml_upload_expired", "Start a new upload for this version.")
		return
	}
	invalid := func() {
		fail(w, 400, "invalid_ml_manifest", "Send one manifest that lists each file's path, size and SHA-256, and one object of text properties.")
	}
	r.Body = http.MaxBytesReader(w, r.Body, mlrepo.MaxManifestBytes+512<<10)
	reader, err := r.MultipartReader()
	if err != nil {
		invalid()
		return
	}
	parts := map[string][]byte{}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(parts) >= 2 || parts[part.FormName()] != nil {
			invalid()
			return
		}
		data, err := io.ReadAll(io.LimitReader(part, mlrepo.MaxManifestBytes+1))
		if err != nil || len(data) == 0 || len(data) > mlrepo.MaxManifestBytes {
			invalid()
			return
		}
		parts[part.FormName()] = data
	}
	var properties map[string]string
	if len(parts) != 2 || parts["additionalData"] == nil || json.Unmarshal(parts["additionalData"], &properties) != nil {
		invalid()
		return
	}
	m, err := mlrepo.Parse(parts[e.Kind+"Manifest"], e, properties)
	var data []byte
	if err == nil {
		data, err = mlrepo.Encode(m)
	}
	if err != nil {
		invalid()
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, strings.NewReader(string(data)), crypt.Digest(data), int64(len(data)))
	if err == nil {
		err = s.DB.PublishMLVersion(r.Context(), i, repo.Name, store.Artifact{Path: e.ManifestPath(), Digest: object.Digest, Size: object.Size, MediaType: store.MLManifestMedia, Metadata: data})
	}
	if errors.Is(err, store.ErrMLMissing) {
		fail(w, 422, "ml_file_missing", "Upload every file the manifest names to this model or dataset, then commit again.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

type mlFileView struct {
	mlrepo.File
	URL string `json:"download_url"`
}

// mlManifest answers the client's manifest read with a download URL for each
// file, below this repository.
func (s *Server) mlManifest(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, e mlrepo.Entity) {
	var m mlrepo.Manifest
	var err error
	if repo.Mode == "proxy" {
		_, m, err = s.mlProxyManifest(r.Context(), i, repo, e, forceRefresh(r))
	} else {
		_, m, _, err = s.DB.MLVersion(r.Context(), i, repo, e)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	base := strings.TrimSuffix(s.PublicURL, "/") + "/artifactory/" + repo.Name + "/"
	view := func(slot string) []mlFileView {
		var out []mlFileView
		for _, f := range m.Slot(slot) {
			out = append(out, mlFileView{f, base + (&url.URL{Path: e.FilePath(slot, f.Path)}).EscapedPath()})
		}
		return out
	}
	body := map[string]any{"id": e.Name, "version": e.Version, "created_date": m.Created, e.Kind + "_artifacts": view("files")}
	if m.Format != nil {
		body["model_format"] = m.Format
	}
	if files := view("dependencies"); files != nil {
		body["dependency_artifacts"] = files
	}
	if files := view("code"); files != nil {
		body["code_artifacts"] = files[0]
	}
	if len(m.Properties) > 0 {
		body["properties"] = m.Properties
	}
	writeJSON(w, http.StatusOK, body)
}
