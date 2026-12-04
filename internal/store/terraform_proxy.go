// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/url"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/jackc/pgx/v5"
)

// A Terraform proxy keeps the remote registry's service discovery and
// version lists as catalogs under terraform-catalog/, and its module archives
// and provider files at the hosted storage paths (ADR 0102).
const (
	TerraformProxyCatalogMedia  = "application/vnd.cratectl.terraform-catalog+json"
	TerraformProxyDiscoveryPath = terraformCatalogDirectory + "discovery"
	terraformProxyCatalogLimit  = 16 << 20
	terraformCatalogDirectory   = "terraform-catalog/"
	maxTerraformProxyPlatforms  = 64
)

// TerraformProxyDiscovery holds the remote's module and provider API bases
// as absolute URLs.
type TerraformProxyDiscovery struct {
	Modules   string `json:"modules,omitempty"`
	Providers string `json:"providers,omitempty"`
}

// TerraformProxyPlatform is one platform a remote lists for a provider
// version.
type TerraformProxyPlatform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

// TerraformProxyVersion is one version a remote lists: a module version, or
// a provider version with its protocols and platforms.
type TerraformProxyVersion struct {
	Version   string                   `json:"version"`
	Protocols []string                 `json:"protocols,omitempty"`
	Platforms []TerraformProxyPlatform `json:"platforms,omitempty"`
}

// TerraformProxyCatalog is a checked remote document: service discovery, or
// the versions of one module or provider.
type TerraformProxyCatalog struct {
	Discovery *TerraformProxyDiscovery `json:"discovery,omitempty"`
	Versions  []TerraformProxyVersion  `json:"versions,omitempty"`
}

// TerraformProxyCatalogKind says what a catalog path holds.
type TerraformProxyCatalogKind int

const (
	TerraformDiscovery TerraformProxyCatalogKind = iota + 1
	TerraformModuleVersions
	TerraformProviderVersions
)

func TerraformProxyModuleCatalogPath(a tfmodule.Address) string {
	return terraformCatalogDirectory + "modules/" + a.Key() + "/versions"
}

func TerraformProxyProviderCatalogPath(a tfprovider.Address) string {
	return terraformCatalogDirectory + "providers/" + a.Key() + "/versions"
}

// ParseTerraformProxyCatalogPath reverses the catalog paths for a canonical
// path, returning the module or provider it lists.
func ParseTerraformProxyCatalogPath(p string) (TerraformProxyCatalogKind, tfmodule.Address, tfprovider.Address, bool) {
	if p == TerraformProxyDiscoveryPath {
		return TerraformDiscovery, tfmodule.Address{}, tfprovider.Address{}, true
	}
	rest, ok := strings.CutPrefix(p, terraformCatalogDirectory)
	parts := strings.Split(rest, "/")
	switch {
	case ok && len(parts) == 5 && parts[0] == "modules" && parts[4] == "versions":
		a, valid := tfmodule.ParseAddress(parts[1], parts[2], parts[3])
		return TerraformModuleVersions, a, tfprovider.Address{}, valid && TerraformProxyModuleCatalogPath(a) == p
	case ok && len(parts) == 4 && parts[0] == "providers" && parts[3] == "versions":
		a, valid := tfprovider.ParseAddress(parts[1], parts[2])
		return TerraformProviderVersions, tfmodule.Address{}, a, valid && TerraformProxyProviderCatalogPath(a) == p
	}
	return 0, tfmodule.Address{}, tfprovider.Address{}, false
}

// ValidTerraformProxyBase accepts an absolute http(s) API base URL with no
// credentials, query or fragment, ending in a slash.
func ValidTerraformProxyBase(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && strings.HasSuffix(u.Path, "/")
}

// DecodeTerraformProxyCatalog checks a stored catalog against its path.
func DecodeTerraformProxyCatalog(a Artifact, limit int) (TerraformProxyCatalog, error) {
	var c TerraformProxyCatalog
	kind, _, _, ok := ParseTerraformProxyCatalogPath(a.Path)
	if !ok || a.MediaType != TerraformProxyCatalogMedia || len(a.Metadata) > terraformProxyCatalogLimit || json.Unmarshal(a.Metadata, &c) != nil {
		return c, ErrConflict
	}
	if kind == TerraformDiscovery {
		d := c.Discovery
		if d == nil || c.Versions != nil || d.Modules == "" && d.Providers == "" ||
			d.Modules != "" && !ValidTerraformProxyBase(d.Modules) || d.Providers != "" && !ValidTerraformProxyBase(d.Providers) {
			return c, ErrConflict
		}
		return c, nil
	}
	if c.Discovery != nil || len(c.Versions) > limit {
		return c, ErrConflict
	}
	seen := map[string]bool{}
	for _, v := range c.Versions {
		if !tfmodule.ValidVersion(v.Version) || seen[v.Version] {
			return c, ErrConflict
		}
		seen[v.Version] = true
		if kind == TerraformModuleVersions {
			if v.Protocols != nil || v.Platforms != nil {
				return c, ErrConflict
			}
			continue
		}
		if len(v.Protocols) == 0 || len(v.Protocols) > tfprovider.MaxProtocols || len(v.Platforms) == 0 || len(v.Platforms) > maxTerraformProxyPlatforms {
			return c, ErrConflict
		}
		for _, p := range v.Protocols {
			if !tfprovider.ValidProtocol(p) {
				return c, ErrConflict
			}
		}
		platforms := map[TerraformProxyPlatform]bool{}
		for _, p := range v.Platforms {
			if !tfprovider.ValidPlatform(p.OS, p.Arch) || platforms[p] {
				return c, ErrConflict
			}
			platforms[p] = true
		}
	}
	return c, nil
}

// terraformProxyUnverified are the fill failures that mean the remote's
// bytes did not verify, as opposed to a transient outage.
var terraformProxyUnverified = []string{"upstream_integrity_failure", "upstream_archive_invalid", "upstream_metadata_invalid",
	"upstream_terraform_location_unsupported"}

// ProxyWithdrawal says why policy or the remote withdraws cached paths under
// one prefix of a verifying proxy. Policy holds denied or deleted files.
// Failed holds files whose fill failed or found nothing within the retry
// window, and files that never verified: a remote whose bytes do not verify
// keeps the version withdrawn until a later fill succeeds.
type ProxyWithdrawal struct {
	Policy map[string]bool
	Failed map[string]bool
}

// TerraformProxyWithdrawal is the Terraform proxy's withdrawal set.
type TerraformProxyWithdrawal = ProxyWithdrawal

// Withdrawn reports whether either cause withdraws p.
func (w ProxyWithdrawal) Withdrawn(p string) bool { return w.Policy[p] || w.Failed[p] }

func (s *Store) TerraformProxyWithdrawn(ctx context.Context, i Identity, repo, prefix string, limit int) (TerraformProxyWithdrawal, error) {
	if !strings.HasPrefix(prefix, tfmodule.ArchiveDirectory) && !strings.HasPrefix(prefix, tfprovider.Directory) {
		return ProxyWithdrawal{}, ErrMetadataLimit
	}
	return s.proxyWithdrawn(ctx, i, repo, TerraformFormat, prefix, terraformProxyUnverified, limit)
}

// proxyWithdrawn reads one proxy's withdrawal set under prefix; unverified
// names the fill failures that mean the remote's bytes did not verify.
func (s *Store) proxyWithdrawn(ctx context.Context, i Identity, repo, format, prefix string, unverified []string, limit int) (ProxyWithdrawal, error) {
	var w ProxyWithdrawal
	if limit < 1 {
		return w, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		w = ProxyWithdrawal{Policy: map[string]bool{}, Failed: map[string]bool{}}
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != format || r.Mode != "proxy" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,600),true FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND starts_with(a.path,$2) AND (COALESCE(nl.deleted,false) OR COALESCE(d.decision,a.decision)='denied')
UNION ALL SELECT left(t.path,600),false FROM cratectl.retrievals t WHERE t.repository=$1 AND starts_with(t.path,$2)
 AND (t.state IN ('negative','failed') AND t.fresh_until>clock_timestamp()
  OR t.state='failed' AND t.last_error=ANY($4) AND NOT EXISTS(SELECT 1 FROM cratectl.artifacts c WHERE c.repository=t.repository AND c.path=t.path))
LIMIT $3`, repo, prefix, limit+1, unverified)
		if err != nil {
			return err
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var p string
			var policy bool
			if err := rows.Scan(&p, &policy); err != nil {
				return err
			}
			if count++; count > limit {
				return ErrMetadataLimit
			}
			if policy {
				w.Policy[p] = true
			} else {
				w.Failed[p] = true
			}
		}
		return rows.Err()
	})
	return w, err
}

// TerraformProxyCached reads a cached catalog, module archive or provider
// file of a proxy whatever its decision, review or lifecycle state. A fill
// uses it to bind files to each other; it is never served.
func (s *Store) TerraformProxyCached(ctx context.Context, i Identity, repo, path string) (Artifact, error) {
	var a Artifact
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != TerraformFormat || r.Mode != "proxy" {
			return ErrConflict
		}
		a, err = terraformProxyCachedInTx(ctx, tx, repo, path)
		return err
	})
	return a, err
}

func terraformProxyCachedInTx(ctx context.Context, tx pgx.Tx, repo, path string) (Artifact, error) {
	a := Artifact{Repository: repo, Path: path}
	err := tx.QueryRow(ctx, `SELECT left(digest,65),size,left(media_type,100),CASE WHEN octet_length(metadata::text)<=$3 THEN metadata ELSE NULL END
FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, path, terraformProxyCatalogLimit).Scan(&a.Digest, &a.Size, &a.MediaType, &a.Metadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, err
	}
	if _, _, _, catalog := ParseTerraformProxyCatalogPath(path); catalog {
		_, err = DecodeTerraformProxyCatalog(a, 50000)
	} else if _, _, ok := tfmodule.ParseArchivePath(path); ok {
		_, err = ValidateTerraformModuleArtifact(a)
	} else {
		_, err = ValidateTerraformProviderArtifact(a)
	}
	return a, err
}

// validateTerraformRetrieval checks a filled catalog, module archive or
// provider file. A cached archive or provider file never changes. A provider
// version's signature, key and zips commit only against its cached, verified
// SHA256SUMS: the same publisher key, and each zip's digest as listed.
func validateTerraformRetrieval(ctx context.Context, tx pgx.Tx, repo Repository, lease Retrieval, result RetrievalResult) error {
	if repo.Mode != "proxy" || result.Failure != "" || result.Status != 200 {
		return nil
	}
	if result.Object == nil {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, MediaType: result.MediaType, Digest: result.Object.Digest, Size: result.Object.Size, Metadata: result.Metadata}
	if _, _, _, ok := ParseTerraformProxyCatalogPath(lease.Path); ok {
		if result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := DecodeTerraformProxyCatalog(a, 50000)
		return err
	}
	cached, err := terraformProxyCachedInTx(ctx, tx, repo.Name, lease.Path)
	switch {
	case err == nil && cached.Digest != a.Digest:
		return ErrConflict
	case err != nil && !errors.Is(err, ErrNotFound):
		return err
	}
	if _, _, ok := tfmodule.ParseArchivePath(lease.Path); ok {
		_, err := ValidateTerraformModuleArtifact(a)
		return err
	}
	f, err := ValidateTerraformProviderArtifact(a)
	if err != nil || f.Role == tfprovider.RoleManifest {
		return ErrConflict
	}
	if f.Role == tfprovider.RoleSums {
		if len(f.Sums) == 0 {
			return ErrConflict
		}
		return nil
	}
	sumsArtifact, err := terraformProxyCachedInTx(ctx, tx, repo.Name, tfprovider.FilePath(f.Address(), f.Version, tfprovider.SumsName(f.Address(), f.Version)))
	if err != nil {
		return ErrConflict
	}
	sums, err := ValidateTerraformProviderArtifact(sumsArtifact)
	if err != nil || sums.KeyID != f.KeyID || f.Role == tfprovider.RoleZip && sums.Sums[f.File] != a.Digest {
		return ErrConflict
	}
	return nil
}
