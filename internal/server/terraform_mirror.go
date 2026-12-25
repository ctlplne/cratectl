// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/tfprovider"
)

// Provider network mirrors (ADR 0193). A hosted or proxy Terraform
// repository serves its namespace's providers by the provider network mirror
// protocol at /terraform/REPOSITORY/mirror/, so stock Terraform and OpenTofu
// install them through provider_installation { network_mirror { ... } }.
// Archive hashes come from the SHA256SUMS each release was accepted with,
// whose signature was verified, and archives are served under current
// policy. The hostname segment names the registry the configuration's
// source addresses use; the repository's namespace decides the content.

var terraformMirrorHostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)

// terraformMirrorSumsLimit bounds the SHA256SUMS a mirror reads.
const terraformMirrorSumsLimit = 1 << 20

// terraformMirrorGrantScope seals an archive location. Clients fetch mirror
// archives without the mirror's credentials, so each location is a
// short-lived grant sealed to the caller's credential, the repository, the
// platform and the archive's verified digest.
const terraformMirrorGrantScope = "terraform-mirror-archive"

func (s *Server) terraformMirror(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, parts []string) {
	if !terraformRead(w, r) {
		return
	}
	if repo.Mode == "group" {
		fail(w, 404, "terraform_mirror_unavailable", "Configure a network mirror for a hosted or proxy Terraform repository.")
		return
	}
	if len(parts) != 4 || !terraformMirrorHostPattern.MatchString(strings.ToLower(parts[0])) {
		respondErr(w, store.ErrNotFound)
		return
	}
	address, ok := tfprovider.ParseAddress(parts[1], parts[2])
	if !ok || address.Namespace != repo.Name {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, name, force := r.Context(), parts[3], forceRefresh(r)
	listed, err := s.terraformMirrorVersions(ctx, i, repo, address, force)
	if err == nil && len(listed) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	switch {
	case name == "index.json":
		versions := map[string]any{}
		for _, v := range listed {
			versions[v.Version] = map[string]any{}
		}
		s.writeTerraformJSON(w, r, map[string]any{"versions": versions})
	case strings.HasSuffix(name, ".json"):
		version := strings.TrimSuffix(name, ".json")
		index := slices.IndexFunc(listed, func(v store.TerraformProxyVersion) bool { return v.Version == version })
		if index < 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		sums, err := s.terraformMirrorSums(ctx, i, repo, address, version, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		archives := map[string]any{}
		for _, p := range listed[index].Platforms {
			zip := tfprovider.ZipName(address, version, p.OS, p.Arch)
			digest, ok := sums[zip]
			if !ok {
				continue
			}
			token, err := s.PaginationKey.SealGrant(terraformMirrorGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name, address.Type, version,
				p.OS, p.Arch, digest}, time.Now().Add(terraformGrantLifetime))
			if err != nil {
				fail(w, 503, "terraform_grant_unavailable", "Configure the shared pagination key so download grants can be issued.")
				return
			}
			// Relative to this document, so the archive is fetched from the
			// host the client reached the mirror at: /terraform/_mirror/.
			archives[p.OS+"_"+p.Arch] = map[string]any{"url": "../../../../../_mirror/" + token + "/" + zip, "hashes": []string{"zh:" + digest}}
		}
		w.Header().Set("Cache-Control", "no-store")
		if len(archives) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		s.writeTerraformJSON(w, r, map[string]any{"archives": archives})
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// terraformMirrorVersions lists a provider's versions and their platforms
// as the registry protocol offers them: a proxy's listed remote versions, or
// a hosted repository's complete versions.
func (s *Server) terraformMirrorVersions(ctx context.Context, i store.Identity, repo store.Repository, address tfprovider.Address, force bool) ([]store.TerraformProxyVersion, error) {
	if repo.Mode == "proxy" {
		return s.terraformProxyProviderVersions(ctx, i, repo, address, force, true)
	}
	versions, _, err := s.terraformProviderVersions(ctx, i, repo, address)
	if err != nil {
		return nil, err
	}
	out := make([]store.TerraformProxyVersion, 0, len(versions))
	for _, v := range versions {
		listed := store.TerraformProxyVersion{Version: v.version, Protocols: v.protocols}
		for _, zip := range v.zips {
			listed.Platforms = append(listed.Platforms, store.TerraformProxyPlatform{OS: zip.File.OS, Arch: zip.File.Arch})
		}
		out = append(out, listed)
	}
	return out, nil
}

// terraformMirrorSums reads a version's SHA256SUMS, filling a proxy's sums,
// signature and key first as a download does, so the sums verified.
func (s *Server) terraformMirrorSums(ctx context.Context, i store.Identity, repo store.Repository, address tfprovider.Address, version string, force bool) (map[string]string, error) {
	if repo.Mode == "proxy" {
		for _, name := range []string{tfprovider.SumsName(address, version), tfprovider.SignatureName(address, version), tfprovider.KeyFile} {
			if _, err := s.resolveProxy(ctx, i, repo, tfprovider.FilePath(address, version, name), force); err != nil {
				return nil, err
			}
		}
	}
	resolved, _, err := s.terraformFile(ctx, i, repo, tfprovider.FilePath(address, version, tfprovider.SumsName(address, version)))
	if err != nil {
		return nil, err
	}
	raw, err := s.readSmallArtifact(ctx, i.Tenant, resolved.artifact, terraformMirrorSumsLimit)
	if err != nil {
		return nil, err
	}
	sums, err := tfprovider.ParseSums(raw)
	if err != nil {
		return nil, store.ErrNotFound
	}
	return sums, nil
}

// serveTerraformMirrorGrant redeems a mirror archive grant: as the
// credential it was sealed to, it fills and serves the archive, which must
// have the digest the release's SHA256SUMS gave it.
func (s *Server) serveTerraformMirrorGrant(w http.ResponseWriter, r *http.Request, rest string) {
	token, _, ok := strings.Cut(rest, "/")
	if !terraformRead(w, r) {
		return
	}
	fields, err := s.PaginationKey.OpenGrant(terraformMirrorGrantScope, token, time.Now())
	if !ok || err != nil || len(fields) != 10 {
		fail(w, 404, "not_found", "Request a new archive location from the mirror.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3],
		Path: terraformProviderPath(tfprovider.Address{Type: fields[5]}, fields[6])}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err != nil {
		respondErr(w, err)
		return
	}
	address, ok := tfprovider.ParseAddress(repo.Name, fields[5])
	if !ok || repo.Format != store.TerraformFormat || (repo.Mode != "hosted" && repo.Mode != "proxy") {
		respondErr(w, store.ErrNotFound)
		return
	}
	s.terraformMirrorArchive(w, r, i, repo, address, fields[6], store.TerraformProxyPlatform{OS: fields[7], Arch: fields[8]}, fields[9])
}

// terraformMirrorArchive serves one platform's zip, filling a proxy's
// verified files first as a download does.
func (s *Server) terraformMirrorArchive(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, address tfprovider.Address, version string, p store.TerraformProxyPlatform, digest string) {
	ctx := r.Context()
	if repo.Mode == "proxy" {
		fill := context.WithValue(ctx, terraformProxyPlatformKey{}, p)
		for _, name := range []string{tfprovider.SumsName(address, version), tfprovider.SignatureName(address, version), tfprovider.KeyFile,
			tfprovider.ZipName(address, version, p.OS, p.Arch)} {
			if _, err := s.resolveProxy(fill, i, repo, tfprovider.FilePath(address, version, name), forceRefresh(r)); err != nil && !errors.Is(err, store.ErrDenied) {
				respondErr(w, err)
				return
			}
		}
	}
	resolved, _, err := s.terraformFile(ctx, i, repo, tfprovider.FilePath(address, version, tfprovider.ZipName(address, version, p.OS, p.Arch)))
	if err == nil && resolved.artifact.Digest != digest {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.serveResolvedArtifact(w, r, i, resolved)
}
