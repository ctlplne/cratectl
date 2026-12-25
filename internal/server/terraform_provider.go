// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/Masterminds/semver/v3"
)

// terraformProviderVersion gathers the current files of one version. A
// version is offered only while its sums, signature, key, manifest and at
// least one platform zip are all current for the caller.
type terraformProviderVersion struct {
	version   string
	protocols []string
	files     map[string]store.TerraformProviderEntry
	zips      []store.TerraformProviderEntry
}

// complete reports whether every file a version needs is current. A proxy
// stores no protocol manifest: protocols come from the remote's version list.
func (v terraformProviderVersion) complete(proxy bool) bool {
	for _, role := range []string{tfprovider.RoleSums, tfprovider.RoleSignature, tfprovider.RoleKey, tfprovider.RoleManifest} {
		if _, ok := v.files[role]; !ok && !(proxy && role == tfprovider.RoleManifest) {
			return false
		}
	}
	return len(v.zips) > 0
}

// terraformProviderVersions returns the complete versions of one provider
// and the address its files are stored under: the repository's own, or in a
// group the owning member's namespace with the same type.
func (s *Server) terraformProviderVersions(ctx context.Context, i store.Identity, repo store.Repository, address tfprovider.Address) ([]terraformProviderVersion, tfprovider.Address, error) {
	stored := address
	var entries []store.TerraformProviderEntry
	var err error
	if repo.Mode == "group" {
		var owner string
		entries, owner, err = s.DB.TerraformGroupProviderFiles(ctx, i, repo.Name, address.Type, repo.SourceRevision, s.NativeVersionLimit)
		stored.Namespace = owner
	} else {
		// Through a reviewed group, a proxy member offers only allowed files.
		via, _ := ctx.Value(terraformGroupVia{}).(store.Repository)
		entries, err = s.DB.TerraformProviderFilesReviewed(ctx, i, repo.Name, address, via.RequireReview, s.NativeVersionLimit)
	}
	if err != nil {
		return nil, stored, err
	}
	byVersion := map[string]*terraformProviderVersion{}
	for _, entry := range entries {
		v := byVersion[entry.File.Version]
		if v == nil {
			v = &terraformProviderVersion{version: entry.File.Version, protocols: entry.File.Protocols, files: map[string]store.TerraformProviderEntry{}}
			byVersion[entry.File.Version] = v
		}
		if entry.File.Role == tfprovider.RoleZip {
			v.zips = append(v.zips, entry)
		} else {
			v.files[entry.File.Role] = entry
		}
	}
	var versions []terraformProviderVersion
	for _, v := range byVersion {
		if v.complete(repo.Mode == "proxy") {
			versions = append(versions, *v)
		}
	}
	slices.SortFunc(versions, func(a, b terraformProviderVersion) int {
		left, _ := semver.StrictNewVersion(a.version)
		right, _ := semver.StrictNewVersion(b.version)
		return right.Compare(left)
	})
	return versions, stored, nil
}

func (s *Server) terraformProviderVersionList(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfprovider.Address) {
	versions, _, err := s.terraformProviderVersions(r.Context(), i, repo, address)
	if err == nil && len(versions) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(versions))
	for _, v := range versions {
		platforms := make([]map[string]string, 0, len(v.zips))
		for _, zip := range v.zips {
			platforms = append(platforms, map[string]string{"os": zip.File.OS, "arch": zip.File.Arch})
		}
		out = append(out, map[string]any{"version": v.version, "protocols": v.protocols, "platforms": platforms})
	}
	s.writeTerraformJSON(w, r, map[string]any{"versions": out})
}

// terraformProviderDownload answers one platform's download request. Stock
// clients fetch the zip, SHA256SUMS and signature without registry
// credentials, so each location is a grant sealed to this credential and the
// file's exact digest. The publisher key travels in the response.
func (s *Server) terraformProviderDownload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfprovider.Address, version, os, arch string) {
	if !tfprovider.ValidVersion(version) || !tfprovider.ValidPlatform(os, arch) {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx := r.Context()
	versions, stored, err := s.terraformProviderVersions(ctx, i, repo, address)
	if err != nil {
		respondErr(w, err)
		return
	}
	index := slices.IndexFunc(versions, func(v terraformProviderVersion) bool { return v.version == version })
	if index < 0 {
		respondErr(w, store.ErrNotFound)
		return
	}
	v := versions[index]
	zipIndex := slices.IndexFunc(v.zips, func(e store.TerraformProviderEntry) bool { return e.File.OS == os && e.File.Arch == arch })
	if zipIndex < 0 {
		respondErr(w, store.ErrNotFound)
		return
	}
	zip := v.zips[zipIndex]
	keyEntry := v.files[tfprovider.RoleKey]
	keyPath := tfprovider.FilePath(stored, version, tfprovider.KeyFile)
	// Through a group, files resolve and grants are sealed through the group,
	// so its policy applies when each grant is redeemed.
	source := repo
	if via, ok := ctx.Value(terraformGroupVia{}).(store.Repository); ok {
		source = via
	}
	resolved, _, err := s.terraformFile(ctx, i, source, keyPath)
	if err == nil && resolved.artifact.Digest != keyEntry.Digest {
		err = store.ErrNotFound
	}
	var key []byte
	if err == nil {
		key, err = s.readSmallArtifact(ctx, i.Tenant, resolved.artifact, crypt.MaxOpenPGPKeyBytes)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	grant := func(entry store.TerraformProviderEntry) (string, error) {
		path := tfprovider.FilePath(stored, version, entry.File.File)
		token, err := s.PaginationKey.SealGrant(terraformGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, source.Name, path,
			entry.Digest}, time.Now().Add(terraformGrantLifetime))
		return s.url("/terraform/_grant/" + token + "/" + entry.File.File), err
	}
	download, err1 := grant(zip)
	sums, err2 := grant(v.files[tfprovider.RoleSums])
	signature, err3 := grant(v.files[tfprovider.RoleSignature])
	if err := errors.Join(err1, err2, err3); err != nil {
		fail(w, 503, "terraform_grant_unavailable", "Configure the shared pagination key so download grants can be issued.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeTerraformJSON(w, r, map[string]any{"protocols": v.protocols, "os": os, "arch": arch, "filename": zip.File.File,
		"download_url": download, "shasums_url": sums, "shasums_signature_url": signature, "shasum": zip.Digest,
		"signing_keys": map[string]any{"gpg_public_keys": []map[string]string{{"key_id": zip.File.KeyID, "ascii_armor": string(key)}}}})
}

func (s *Server) readSmallArtifact(ctx context.Context, tenant string, a store.Artifact, limit int) ([]byte, error) {
	if a.Size > int64(limit) {
		return nil, store.ErrMetadataLimit
	}
	file, err := s.Blobs.OpenVerified(ctx, tenant, a.Digest, a.Size)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, int64(limit)))
}

// publishTerraformProvider stores one provider version from an uncompressed
// tar of its release files. Every member is staged and synced first; the
// publisher's signature over SHA256SUMS must verify with the bundled key, the
// zips must match SHA256SUMS and pass inert inspection, and then all files
// commit together through the mutation journal.
func (s *Server) publishTerraformProvider(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfprovider.Address, version string) {
	if !tfprovider.ValidVersion(version) {
		fail(w, 400, "invalid_terraform_version", "Publish a strict SemVer 2 version such as 1.2.0, without a leading v.")
		return
	}
	if r.ContentLength > tfprovider.MaxBundleBytes {
		fail(w, 413, "terraform_provider_budget", "Reduce the provider bundle within the upload limit.")
		return
	}
	if !i.CanWrite() {
		respondErr(w, store.ErrDenied)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	stage := func(name string, body io.Reader, size int64) (string, error) {
		object, err := s.Blobs.Put(ctx, i.Tenant, body, "", size)
		return object.Digest, err
	}
	bundle, err := tfprovider.ReadBundle(ctx, http.MaxBytesReader(w, r.Body, tfprovider.MaxBundleBytes), address, version, stage)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		fail(w, 413, "terraform_provider_budget", "Reduce the provider bundle within the upload limit.")
		return
	case errors.Is(err, tfprovider.ErrBundle), errors.Is(err, blob.ErrLength):
		fail(w, 422, "invalid_terraform_provider", "Publish an uncompressed tar of this version's platform zips, "+
			"SHA256SUMS listing them, its detached signature, the protocol manifest and signing-key.asc, named as in a provider release.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	keyID, err := crypt.VerifyOpenPGPDetached(bundle.Key, bundle.Signature, bundle.Sums)
	if err != nil {
		fail(w, 422, "invalid_terraform_provider_signature", "Sign SHA256SUMS with the publisher's RSA or Ed25519 key and include that key as signing-key.asc.")
		return
	}
	artifacts := make([]store.Artifact, 0, len(bundle.Members))
	for _, m := range bundle.Members {
		file := store.TerraformProviderFile{Namespace: address.Namespace, Type: address.Type, Version: version, File: m.Name, Role: m.Role,
			OS: m.OS, Arch: m.Arch, Protocols: bundle.Protocols, KeyID: keyID, Verified: true}
		if m.Role == tfprovider.RoleZip {
			opened, err := s.Blobs.OpenVerified(ctx, i.Tenant, m.Digest, m.Size)
			if err != nil {
				respondErr(w, err)
				return
			}
			file.Executable, err = tfprovider.InspectZip(opened, m.Size, address)
			opened.Close()
			if err != nil {
				fail(w, 422, "invalid_terraform_provider", "Each platform zip must hold the terraform-provider-"+address.Type+
					" executable and only regular files with contained, distinct names.")
				return
			}
		}
		encoded, err := json.Marshal(file, json.Deterministic(true))
		if err != nil {
			respondErr(w, err)
			return
		}
		artifacts = append(artifacts, store.Artifact{Path: tfprovider.FilePath(address, version, m.Name), Digest: m.Digest, Size: m.Size,
			MediaType: store.TerraformProviderMedia(m.Role), Metadata: encoded})
	}
	if err := s.DB.PublishTerraformProvider(ctx, i, repo.Name, artifacts); err != nil {
		respondErr(w, err)
		return
	}
	paths := make([]string, 0, len(artifacts))
	for _, a := range artifacts {
		paths = append(paths, a.Path)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"version": version, "key_id": keyID, "protocols": bundle.Protocols, "paths": paths})
}

// terraformFile resolves a module archive or provider file through the
// shared path and checks its registry metadata.
func (s *Server) terraformFile(ctx context.Context, i store.Identity, repo store.Repository, path string) (resolvedArtifact, string, error) {
	if strings.HasPrefix(path, tfprovider.Directory) {
		resolved, err := s.terraformResolve(ctx, i, repo, path)
		if err != nil {
			return resolved, "", err
		}
		f, err := store.ValidateTerraformProviderArtifact(resolved.artifact)
		return resolved, f.File, err
	}
	resolved, module, err := s.terraformModule(ctx, i, repo, path)
	return resolved, module.Name + "-" + module.Version + ".tar.gz", err
}
