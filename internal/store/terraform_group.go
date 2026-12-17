// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/jackc/pgx/v5"
)

// TerraformModuleGroupKey is the namespace-owner key of one module:
// modules/NAMESPACE/NAME/SYSTEM/. An owner prefix modules/NAMESPACE/ selects
// a whole module namespace.
func TerraformModuleGroupKey(a tfmodule.Address) string {
	return tfmodule.ArchiveDirectory + a.Key() + "/"
}

// TerraformProviderGroupKey is the namespace-owner key of one provider type:
// providers/TYPE/. A group is its own provider namespace, so a provider is
// owned by type alone.
func TerraformProviderGroupKey(kind string) string {
	return tfprovider.Directory + strings.ToLower(kind) + "/"
}

// terraformRetains reports whether a hosted member holds any module or
// provider file under prefix, whatever its decision, review or lifecycle
// state.
func terraformRetains(ctx context.Context, tx pgx.Tx, i Identity, member, prefix string) (bool, error) {
	var retains bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=ANY($4))`,
		i.Tenant, member, prefix, append(terraformProviderMediaTypes(), TerraformModuleMedia)).Scan(&retains)
	return retains, err
}

// terraformGroupOwner returns the hosted member that owns a module or
// provider type in a Terraform group: its explicit namespace owner, or else
// the first hosted member retaining any file of it. A denied, unreviewed or
// deleted version still retains it, so a lower member never substitutes other
// bytes (ADR 0100). Proxy members are consulted by the server only for what
// no hosted member owns, so a remote never shadows a private module or
// provider. prefix gives a member's stored path prefix for the module or
// provider.
func terraformGroupOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, key string, prefix func(member string) string) (string, error) {
	for _, member := range MembersForPath(group, key) {
		if sources[member].Mode != "hosted" {
			continue
		}
		retains, err := terraformRetains(ctx, tx, i, member, prefix(member))
		if err != nil {
			return "", err
		}
		if retains {
			return member, nil
		}
	}
	return "", ErrNotFound
}

func terraformModuleOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, address tfmodule.Address) (string, error) {
	key := TerraformModuleGroupKey(address)
	return terraformGroupOwner(ctx, tx, i, group, sources, key, func(string) string { return key })
}

func terraformProviderOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, kind string) (string, error) {
	return terraformGroupOwner(ctx, tx, i, group, sources, TerraformProviderGroupKey(kind), func(member string) string {
		return tfprovider.Directory + member + "/" + strings.ToLower(kind) + "/"
	})
}

// TerraformGroupModules lists the current consumable module versions of a
// Terraform group. Each module's versions come only from its owner, under the
// group's and the owner's review policy. A non-nil address restricts the
// listing to that module.
func (s *Store) TerraformGroupModules(ctx context.Context, i Identity, repo string, address *tfmodule.Address, revision int64, limit int) ([]TerraformModuleEntry, error) {
	if limit < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []TerraformModuleEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries = nil
		group, sources, err := groupInTx(ctx, tx, i, repo, TerraformFormat, revision, true)
		if err != nil {
			return err
		}
		if address != nil {
			owner, err := terraformModuleOwner(ctx, tx, i, group, sources, *address)
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			entries, err = terraformModulesInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, address, limit)
			return err
		}
		owners := map[string]string{}
		for _, member := range group.Settings.Members {
			if sources[member].Mode != "hosted" {
				continue
			}
			listed, err := terraformModulesInTx(ctx, tx, member, group.RequireReview || sources[member].RequireReview, nil, limit-len(entries))
			if err != nil {
				return err
			}
			for _, entry := range listed {
				module := entry.Module.Address()
				owner, known := owners[module.Key()]
				if !known {
					if owner, err = terraformModuleOwner(ctx, tx, i, group, sources, module); err != nil {
						return err
					}
					owners[module.Key()] = owner
				}
				if owner == member {
					entries = append(entries, entry)
				}
			}
		}
		return nil
	})
	return entries, err
}

// TerraformGroupProviderFiles lists the current consumable files of one
// provider type in a Terraform group, read from the member that owns the
// type, and that owner. The files keep the owner's own provider namespace.
func (s *Store) TerraformGroupProviderFiles(ctx context.Context, i Identity, repo, kind string, revision int64, limit int) ([]TerraformProviderEntry, string, error) {
	if limit < 1 {
		return nil, "", ErrMetadataLimit
	}
	limit = min(limit, 50000)
	var entries []TerraformProviderEntry
	var owner string
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		entries, owner = nil, ""
		group, sources, err := groupInTx(ctx, tx, i, repo, TerraformFormat, revision, true)
		if err != nil {
			return err
		}
		owner, err = terraformProviderOwner(ctx, tx, i, group, sources, kind)
		if errors.Is(err, ErrNotFound) {
			owner = ""
			return nil
		}
		if err != nil {
			return err
		}
		address, ok := tfprovider.ParseAddress(owner, kind)
		if !ok {
			return ErrConflict
		}
		entries, err = terraformProviderFilesInTx(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, address, limit)
		return err
	})
	return entries, owner, err
}

// TerraformGroupArtifact reads one stored module archive or provider file of
// a Terraform group from the member that owns it under current group and
// member policy. A provider file must sit in its owner's namespace.
func (s *Store) TerraformGroupArtifact(ctx context.Context, i Identity, repo, path string, revision int64) (Artifact, Repository, error) {
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, repo, TerraformFormat, revision, true)
		if err != nil {
			return err
		}
		var owner string
		if module, _, ok := tfmodule.ParseArchivePath(path); ok {
			owner, err = terraformModuleOwner(ctx, tx, i, group, sources, module)
		} else if provider, _, _, ok := tfprovider.ParseFilePath(path); ok {
			owner, err = terraformProviderOwner(ctx, tx, i, group, sources, provider.Type)
			if err == nil && provider.Namespace != owner {
				err = ErrNotFound
			}
		} else {
			err = ErrNotFound
		}
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		budget.sqlMetadataBytes = terraformMetadataLimit
		a, err = readArtifact(ctx, tx, owner, path, group.RequireReview || selected.RequireReview, budget)
		return err
	})
	return a, selected, err
}

// TerraformGroupRoute reports whether a hosted member of a Terraform group
// owns a module (address set) or a provider type, and lists the proxy
// members its namespace owner allows, in member order, each read under the
// requester's own grant.
func (s *Store) TerraformGroupRoute(ctx context.Context, i Identity, repo string, address *tfmodule.Address, kind string, revision int64) (bool, []Repository, error) {
	owned := false
	var proxies []Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		owned, proxies = false, nil
		group, sources, err := groupInTx(ctx, tx, i, repo, TerraformFormat, revision, true)
		if err != nil {
			return err
		}
		var key string
		if address != nil {
			key = TerraformModuleGroupKey(*address)
			_, err = terraformModuleOwner(ctx, tx, i, group, sources, *address)
		} else {
			key = TerraformProviderGroupKey(kind)
			_, err = terraformProviderOwner(ctx, tx, i, group, sources, kind)
		}
		if err == nil {
			owned = true
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		for _, member := range MembersForPath(group, key) {
			if sources[member].Mode == "proxy" {
				proxies = append(proxies, sources[member])
			}
		}
		return nil
	})
	return owned, proxies, err
}
