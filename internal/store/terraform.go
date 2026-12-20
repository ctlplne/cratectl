// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/tfmodule"
	"github.com/jackc/pgx/v5"
)

const TerraformFormat = "terraform"
const TerraformModuleMedia = "application/gzip"
const terraformMetadataLimit = 64 << 10

// TerraformModule is the registry view of one published module archive.
// The address keeps the case first published; lookups compare without case.
type TerraformModule struct {
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	System    string   `json:"system"`
	Version   string   `json:"version"`
	RootFiles []string `json:"root_files"`
	Validated bool     `json:"archive_validated"`
	// Source is the go-getter git location a proxy's remote answered for
	// a module kept in git, whose host archive the proxy cached (ADR 0210).
	// Dir is the module's directory within that archive, which a download
	// location names with go-getter's // syntax.
	Source string `json:"source,omitempty"`
	Dir    string `json:"dir,omitempty"`
}

func (m TerraformModule) Address() tfmodule.Address {
	return tfmodule.Address{Namespace: m.Namespace, Name: m.Name, System: m.System}
}

// TerraformModuleEntry is one current, consumable module version.
type TerraformModuleEntry struct {
	Module  TerraformModule
	Digest  string
	Created time.Time
}

func ValidateTerraformModuleArtifact(a Artifact) (TerraformModule, error) {
	var module TerraformModule
	address, version, ok := tfmodule.ParseArchivePath(a.Path)
	if !ok || a.MediaType != TerraformModuleMedia || a.Size < 32 || a.Size > tfmodule.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > terraformMetadataLimit || json.Unmarshal(a.Metadata, &module) != nil || !module.Validated || module.Version != version ||
		len(module.RootFiles) == 0 || len(module.RootFiles) > 64 {
		return TerraformModule{}, ErrConflict
	}
	parsed, valid := tfmodule.ParseAddress(module.Namespace, module.Name, module.System)
	if !valid || parsed.Key() != address.Key() {
		return TerraformModule{}, ErrConflict
	}
	// A module from a git archive names its source and its directory there.
	if (module.Source == "") != (module.Dir == "") || module.Dir != "" && (!tfmodule.ValidDirectory(module.Dir) ||
		len(module.Source) > 2048 || !strings.HasPrefix(module.Source, "git::https://")) {
		return TerraformModule{}, ErrConflict
	}
	return module, nil
}

func (s *Store) PublishTerraformModule(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateTerraformModuleArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "terraform.module.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != TerraformFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// TerraformModules lists current module versions the caller may consume in
// one snapshot: denied, deleted and unapproved bytes are omitted. A non-nil
// address restricts the listing to that module. A proxy lists its cached
// archives.
func (s *Store) TerraformModules(ctx context.Context, i Identity, repo string, address *tfmodule.Address, limit int) ([]TerraformModuleEntry, error) {
	return s.TerraformModulesReviewed(ctx, i, repo, address, false, limit)
}

// TerraformModulesReviewed lists module versions as TerraformModules does;
// with review set it lists only allowed versions whatever the repository's
// own policy, as a reviewed group reading a proxy member does.
func (s *Store) TerraformModulesReviewed(ctx context.Context, i Identity, repo string, address *tfmodule.Address, review bool, limit int) ([]TerraformModuleEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []TerraformModuleEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != TerraformFormat || r.Mode != "hosted" && r.Mode != "proxy" {
			return ErrConflict
		}
		entries, err = terraformModulesInTx(ctx, tx, repo, r.RequireReview || review, address, limit)
		return err
	})
	return entries, err
}

// terraformModulesInTx lists one hosted repository's current consumable
// module versions, failing rather than truncating past limit. A non-nil
// address restricts the listing to that module.
func terraformModulesInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, address *tfmodule.Address, limit int) ([]TerraformModuleEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	prefix := tfmodule.ArchiveDirectory
	if address != nil {
		prefix += address.Key() + "/"
	}
	rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, TerraformModuleMedia, review, prefix, limit+1, terraformMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []TerraformModuleEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		a := Artifact{MediaType: TerraformModuleMedia}
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &created, &a.Metadata); err != nil {
			return nil, err
		}
		module, err := ValidateTerraformModuleArtifact(a)
		if err != nil {
			return nil, err
		}
		if address == nil || strings.EqualFold(module.Address().Key(), address.Key()) {
			entries = append(entries, TerraformModuleEntry{Module: module, Digest: a.Digest, Created: created})
		}
	}
	return entries, rows.Err()
}
