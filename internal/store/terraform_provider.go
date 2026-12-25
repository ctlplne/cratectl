// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"slices"
	"time"

	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/jackc/pgx/v5"
)

// Media types of the files of one provider version, by role.
var terraformProviderMedia = map[string]string{
	tfprovider.RoleZip:       "application/zip",
	tfprovider.RoleSums:      "text/plain; charset=utf-8",
	tfprovider.RoleSignature: "application/pgp-signature",
	tfprovider.RoleKey:       "application/pgp-keys",
	tfprovider.RoleManifest:  "application/json",
}

func TerraformProviderMedia(role string) string { return terraformProviderMedia[role] }

// TerraformProviderFile is the registry view of one file of a provider
// version. Every file records the version's protocols and the publisher key
// that verified its SHA256SUMS at publication.
type TerraformProviderFile struct {
	Namespace  string   `json:"namespace"`
	Type       string   `json:"type"`
	Version    string   `json:"version"`
	File       string   `json:"file"`
	Role       string   `json:"role"`
	OS         string   `json:"os,omitempty"`
	Arch       string   `json:"arch,omitempty"`
	Executable string   `json:"executable,omitempty"`
	Protocols  []string `json:"protocols"`
	KeyID      string   `json:"key_id"`
	Verified   bool     `json:"signature_verified"`
	// Sums holds a proxy's verified SHA256SUMS entries for the platform
	// zips, on the SHA256SUMS file only (ADR 0102).
	Sums map[string]string `json:"zip_sums,omitempty"`
}

func (f TerraformProviderFile) Address() tfprovider.Address {
	return tfprovider.Address{Namespace: f.Namespace, Type: f.Type}
}

// TerraformProviderEntry is one current, consumable provider file.
type TerraformProviderEntry struct {
	File    TerraformProviderFile
	Digest  string
	Size    int64
	Created time.Time
}

func ValidateTerraformProviderArtifact(a Artifact) (TerraformProviderFile, error) {
	var f TerraformProviderFile
	address, version, file, ok := tfprovider.ParseFilePath(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 1 || a.Size > tfprovider.MaxZipBytes || len(a.Metadata) > terraformMetadataLimit ||
		json.Unmarshal(a.Metadata, &f) != nil || !f.Verified || f.Version != version || f.File != file || len(f.KeyID) != 16 ||
		len(f.Protocols) == 0 || len(f.Protocols) > 8 {
		return TerraformProviderFile{}, ErrConflict
	}
	parsed, valid := tfprovider.ParseAddress(f.Namespace, f.Type)
	role, os, arch, known := tfprovider.Role(address, version, file)
	if !valid || parsed.Key() != address.Key() || !known || role != f.Role || os != f.OS || arch != f.Arch ||
		a.MediaType != terraformProviderMedia[role] || (role == tfprovider.RoleZip) != (f.Executable != "") ||
		f.Sums != nil && (role != tfprovider.RoleSums || len(f.Sums) == 0 || len(f.Sums) > 64) {
		return TerraformProviderFile{}, ErrConflict
	}
	for name, digest := range f.Sums {
		if zip, _, _, ok := tfprovider.Role(address, version, name); !ok || zip != tfprovider.RoleZip || !uploadDigest.MatchString(digest) {
			return TerraformProviderFile{}, ErrConflict
		}
	}
	return f, nil
}

// terraformProviderAt is a provider file's metadata at another hosted
// repository, whose name is its namespace there; the bytes are unchanged.
func terraformProviderAt(a Artifact, namespace string) ([]byte, error) {
	f, err := ValidateTerraformProviderArtifact(a)
	if err != nil {
		return nil, err
	}
	f.Namespace = namespace
	return json.Marshal(f, json.Deterministic(true))
}

// PublishTerraformProvider commits every file of one provider version in one
// journal transaction. A version never changes: identical files are accepted
// again and different bytes at any file conflict.
func (s *Store) PublishTerraformProvider(ctx context.Context, i Identity, repo string, files []Artifact) error {
	roles := map[string]int{}
	version := ""
	for _, a := range files {
		f, err := ValidateTerraformProviderArtifact(a)
		if err != nil || version != "" && f.Address().Key()+"@"+f.Version != version {
			return ErrConflict
		}
		version = f.Address().Key() + "@" + f.Version
		roles[f.Role]++
	}
	if len(files) > 64 || roles[tfprovider.RoleZip] == 0 || roles[tfprovider.RoleSums] != 1 || roles[tfprovider.RoleSignature] != 1 ||
		roles[tfprovider.RoleKey] != 1 || roles[tfprovider.RoleManifest] != 1 {
		return ErrConflict
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "terraform.provider.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != TerraformFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, files); err != nil {
			return nil, 0, err
		}
		paths := make([]string, 0, len(files))
		for _, a := range files {
			paths = append(paths, a.Path)
		}
		return map[string]any{"repository": repo, "paths": paths}, 201, nil
	})
	return err
}

// TerraformProviderFiles lists the current files of one provider that the
// caller may consume, in one snapshot: denied, deleted and unapproved bytes
// are omitted, so a version is offered only while all of its files are. A
// proxy lists its cached files.
func (s *Store) TerraformProviderFiles(ctx context.Context, i Identity, repo string, address tfprovider.Address, limit int) ([]TerraformProviderEntry, error) {
	return s.TerraformProviderFilesReviewed(ctx, i, repo, address, false, limit)
}

// TerraformProviderFilesReviewed lists provider files as TerraformProviderFiles
// does; with review set it lists only allowed files whatever the
// repository's own policy, as a reviewed group reading a proxy member does.
func (s *Store) TerraformProviderFilesReviewed(ctx context.Context, i Identity, repo string, address tfprovider.Address, review bool, limit int) ([]TerraformProviderEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []TerraformProviderEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != TerraformFormat || r.Mode != "hosted" && r.Mode != "proxy" {
			return ErrConflict
		}
		entries, err = terraformProviderFilesInTx(ctx, tx, repo, r.RequireReview || review, address, limit)
		return err
	})
	return entries, err
}

// terraformProviderMediaTypes lists every provider file media type.
func terraformProviderMediaTypes() []string {
	media := make([]string, 0, len(terraformProviderMedia))
	for _, m := range terraformProviderMedia {
		media = append(media, m)
	}
	slices.Sort(media)
	return media
}

// terraformProviderFilesInTx lists one hosted repository's current consumable
// files of one provider, failing rather than truncating past limit.
func terraformProviderFilesInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, address tfprovider.Address, limit int) ([]TerraformProviderEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=ANY($2) AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, terraformProviderMediaTypes(), review, tfprovider.Directory+address.Key()+"/", limit+1, terraformMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []TerraformProviderEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		var a Artifact
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
			return nil, err
		}
		f, err := ValidateTerraformProviderArtifact(a)
		if err != nil {
			return nil, err
		}
		entries = append(entries, TerraformProviderEntry{File: f, Digest: a.Digest, Size: a.Size, Created: created})
	}
	return entries, rows.Err()
}
