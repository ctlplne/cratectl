// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/agentplugins"
	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/composer"
	"ctlplne.dev/cratectl/internal/conda"
	"ctlplne.dev/cratectl/internal/cran"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/debian"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/jetbrains"
	"ctlplne.dev/cratectl/internal/nuget"
	"ctlplne.dev/cratectl/internal/puppetmod"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vsix"
	"github.com/jackc/pgx/v5"
)

type CacheSettings struct {
	FreshSeconds    int  `json:"fresh_seconds"`
	NegativeSeconds int  `json:"negative_seconds"`
	StaleSeconds    int  `json:"stale_seconds"`
	RequireChecksum bool `json:"require_checksum"`
	AllowNoStore    bool `json:"allow_no_store"`
	AllowLegacyNPM  bool `json:"allow_legacy_npm_shasum"`
}
type RepositorySettings struct {
	Upstream        *upstream.Config  `json:"upstream,omitempty"`
	Cache           CacheSettings     `json:"cache"`
	Members         []string          `json:"members,omitempty"`
	NamespaceOwners map[string]string `json:"namespace_owners,omitempty"`
	// ProtectHostedNames lets no proxy of a group answer for a package name
	// that a hosted member has published (ADR 0246).
	ProtectHostedNames bool              `json:"protect_hosted_names,omitempty"`
	DownloadSources    []upstream.Config `json:"download_sources,omitempty"`
	PythonIndexFormat  string            `json:"python_index_format,omitempty"`
	NuGetServiceIndex  bool              `json:"nuget_service_index,omitempty"`
	// NuGetRegistration is a NuGet proxy's upstream registration resource
	// (RegistrationsBaseUrl), whose leaves state when each version was
	// published, for the published maturity clock (ADR 0173), and whose
	// catalog entries describe versions the proxy has not stored in the
	// registrations it serves (ADR 0215).
	NuGetRegistration *upstream.Config `json:"nuget_registration,omitempty"`
	// NuGetSearch is a NuGet proxy's upstream search resource
	// (SearchQueryService), which the proxy forwards client searches to
	// (ADR 0216).
	NuGetSearch         *upstream.Config     `json:"nuget_search,omitempty"`
	DebianDistribution  *debian.Distribution `json:"debian_distribution,omitempty"`
	OCITokenEndpoint    *upstream.Config     `json:"oci_token_endpoint,omitempty"`
	OCITokenService     string               `json:"oci_token_service,omitempty"`
	MavenSnapshotPolicy string               `json:"maven_snapshot_policy,omitempty"`
	GoChecksumAuthority *GoChecksumAuthority `json:"go_checksum_authority,omitempty"`
	Replication         *ReplicationSettings `json:"replication,omitempty"`
	ReplicationPush     *ReplicationPush     `json:"replication_push,omitempty"`
	Quota               *RepositoryQuota     `json:"quota,omitempty"`
	SignaturePolicy     *SignaturePolicy     `json:"signature_policy,omitempty"`
	VulnerabilityPolicy *VulnerabilityPolicy `json:"vulnerability_policy,omitempty"`
	// HexPublicKey is a Hex proxy's upstream registry key (PEM RSA); the
	// proxy admits only resources it signed (ADR 0145).
	HexPublicKey string `json:"hex_public_key,omitempty"`
	// PodGitArchives are URL prefixes of git hosts with GitHub's archive
	// layout. A CocoaPods proxy caches a pod whose source is a git tag or
	// commit under one of them through the host's archive of it (ADR 0121).
	PodGitArchives []string `json:"pod_git_archives,omitempty"`
	// ModuleGitArchives are URL prefixes of git hosts with GitHub's archive
	// layout. A Terraform proxy caches a module whose remote location is a
	// git tag or commit under one of them through the host's archive of it
	// (ADR 0210).
	ModuleGitArchives []string `json:"module_git_archives,omitempty"`
	// ComposerFirstFetchPins lets a Composer proxy offer distributions
	// whose upstream metadata pins no SHA-256, as packagist.org's GitHub
	// archives carry none: each archive is pinned to the bytes of its first
	// fetch from its source URL, and other bytes are refused thereafter.
	ComposerFirstFetchPins bool `json:"composer_first_fetch_pins,omitempty"`
	// NPMSearch lets an npm proxy pass client searches on to its upstream's
	// search address, -/v1/search (ADR 0247).
	NPMSearch bool `json:"npm_search,omitempty"`
	// CargoSearch is the web API address of a Cargo proxy's upstream, the
	// "api" of its index's config.json. The proxy passes client searches on
	// to api/v1/crates below it (ADR 0248).
	CargoSearch *upstream.Config `json:"cargo_search,omitempty"`
	// NPMSignatureKeys pins an npm proxy's registry signing keys, as the
	// registry's -/npm/v1/keys lists them. The proxy then offers only
	// versions with a registry signature by a pinned key, every one of which
	// verifies (ADR 0163).
	NPMSignatureKeys []NPMSignatureKey `json:"npm_signature_keys,omitempty"`
	// NPMProvenance requires each version an npm proxy fetches to carry
	// SLSA provenance that verifies against a Sigstore trusted root for an
	// accepted publisher identity (ADR 0175).
	NPMProvenance *ProvenancePolicy `json:"npm_provenance,omitempty"`
	// PyPIProvenance requires each file a PyPI proxy fetches to carry a PEP
	// 740 attestation that verifies against a Sigstore trusted root for an
	// accepted publisher identity (ADR 0175).
	PyPIProvenance *ProvenancePolicy `json:"pypi_provenance,omitempty"`
	// MavenSignatureKeys pins the ASCII-armored OpenPGP public keys whose
	// detached .asc signatures a Maven repository requires: a consumer is
	// served an artifact file only when its signature verifies under one of
	// them (ADR 0171).
	MavenSignatureKeys []string `json:"maven_signature_keys,omitempty"`
	// MavenSigstore requires each Maven artifact file a consumer reads to
	// have a Sigstore bundle beside it (FILE.sigstore.json) that signs the
	// file's exact bytes and verifies against a Sigstore trusted root for an
	// accepted publisher identity (ADR 0177).
	MavenSigstore *ProvenancePolicy `json:"maven_sigstore,omitempty"`
	// GitLFSFailover lets a Git LFS group pass over a proxy member whose
	// remote fails during a download when that member would serve any
	// verified object on arrival (ADR 0228).
	GitLFSFailover bool `json:"git_lfs_failover,omitempty"`
}

// NPMSignatureKey is one pinned npm registry signing key: its key ID and
// base64 DER public key.
type NPMSignatureKey struct {
	KeyID string `json:"keyid"`
	Key   string `json:"key"`
}
type Repository struct {
	SourceRevision int64              `json:"source_revision"`
	Name           string             `json:"name"`
	Format         string             `json:"format"`
	Mode           string             `json:"mode"`
	RequireReview  bool               `json:"require_review"`
	Access         string             `json:"access"`
	Settings       RepositorySettings `json:"settings"`
}

func repositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, name, action string) (Repository, error) {
	r, e := repositoryRecordInTx(ctx, tx, i, name, action)
	if e != nil {
		return r, e
	}
	state, e := repositoryStateInTx(ctx, tx, name)
	if e != nil {
		return r, e
	}
	switch state.State {
	case "suspended":
		return r, ErrRepositorySuspended
	case "removed":
		return r, ErrRepositoryRemoved
	case "archived":
		if action != "read" {
			return r, ErrRepositoryArchived
		}
	}
	return r, nil
}

// Lifecycle administration authorizes the retained record without admitting an
// inactive repository to ordinary serving or publication.
// repositoryRowInTx reads a repository's record without an authorization
// check, for the worker's tenant-scoped duties; callers acting for an actor
// use repositoryRecordInTx.
func repositoryRowInTx(ctx context.Context, tx pgx.Tx, name string) (Repository, error) {
	var r Repository
	var settings []byte
	e := tx.QueryRow(ctx, `SELECT name,format,mode,require_review,access,settings,source_revision FROM cratectl.repositories WHERE name=$1`, name).Scan(&r.Name, &r.Format, &r.Mode, &r.RequireReview, &r.Access, &settings, &r.SourceRevision)
	if errors.Is(e, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if e != nil {
		return r, e
	}
	if json.Unmarshal(settings, &r.Settings) != nil {
		return r, errors.New("invalid durable repository configuration")
	}
	return r, nil
}

func repositoryRecordInTx(ctx context.Context, tx pgx.Tx, i Identity, name, action string) (Repository, error) {
	r, e := repositoryRowInTx(ctx, tx, name)
	if e != nil {
		return r, e
	}
	if action == "write" && !i.CanWrite() {
		return r, ErrDenied
	}
	if i.Role == "admin" || r.Access == "tenant" {
		return r, nil
	}
	// An actor's access is its repository grant and those of its teams,
	// together with its path selectors: a revoked grant (both rights cleared) leaves the selectors in
	// force, and a read grant still writes below a writable selector.
	var read, write bool
	if e = tx.QueryRow(ctx, `SELECT COALESCE(bool_or(g.can_read),false),COALESCE(bool_or(g.can_write),false) FROM cratectl.repository_grants g WHERE g.repository=$1 AND `+granted("$2"), name, i.Actor).Scan(&read, &write); e != nil {
		return r, e
	}
	if read && (action != "write" || write) {
		return r, nil
	}
	return r, pathGrantInTx(ctx, tx, i, r.Format, name, action)
}
func (s *Store) Repository(ctx context.Context, i Identity, name string) (Repository, error) {
	var r Repository
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error { var e error; r, e = repositoryInTx(ctx, tx, i, name, "read"); return e })
	return r, e
}

// AuthenticateRepository authenticates a token and reads the repository a
// request names in one transaction: the credential's tenant scopes the read,
// as a separate Authenticate and Repository would. repoErr reports a
// repository that cannot be read after the credential was accepted; err
// reports the credential or the database.
func (s *Store) AuthenticateRepository(ctx context.Context, token, path, name string) (i Identity, r Repository, repoErr error, err error) {
	if len(token) < 32 || len(token) > 256 {
		return i, r, nil, ErrNotFound
	}
	i.CredentialHash = crypt.Digest([]byte(token))
	tx, release, err := s.schemaTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return i, r, nil, err
	}
	defer release()
	defer tx.Rollback(ctx)
	if err = tx.QueryRow(ctx, `SELECT tenant,actor,role FROM cratectl.authenticate($1)`, i.CredentialHash).Scan(&i.Tenant, &i.Actor, &i.Role); err != nil {
		return Identity{}, r, nil, err
	}
	i.Path = path
	if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true),set_config('lock_timeout','5s',true),set_config('statement_timeout','30s',true)`, i.Tenant); err != nil {
		return Identity{}, r, nil, err
	}
	r, repoErr = repositoryInTx(ctx, tx, i, name, "read")
	if err = tx.Commit(ctx); err != nil {
		return Identity{}, Repository{}, nil, err
	}
	return i, r, repoErr, nil
}
func (s *Store) AuthorizeWrite(ctx context.Context, i Identity, name string) error {
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error { _, e := repositoryInTx(ctx, tx, i, name, "write"); return e })
}
func ValidateRepository(r *Repository) error {
	return validateRepository(r, false)
}

// verifiedGoProxy names a change to a Go proxy that already checks modules
// against a checksum authority. It may replace the authority but not drop it:
// an authority blocked by a proven fork must not be escaped by serving
// unverified modules under the same name. Only configurationPreview may set
// it, after reading the actual row.
func validateRepository(r *Repository, verifiedGoProxy bool) error {
	if r.Settings.Quota != nil && !r.Settings.Quota.valid() {
		return errors.New("quota values must be zero (unlimited) or positive and at most 2^60")
	}
	if r.Settings.VulnerabilityPolicy != nil && (r.Mode != "hosted" || !r.Settings.VulnerabilityPolicy.valid()) {
		return errors.New("a vulnerability policy applies to hosted repositories with a feed, a CVSS threshold above 0 and at most 10, and bounded license identifiers")
	}
	if r.Settings.SignaturePolicy != nil && (!(r.Format == "oci" && r.Mode == "hosted" || r.Format == SwiftFormat && (r.Mode == "hosted" || r.Mode == "proxy")) || !r.Settings.SignaturePolicy.validFor(r.Format)) {
		return errors.New("a signature policy applies to hosted OCI repositories with trusted public keys or Notation root certificates (each at most 16) and 1–8 required predicate types, or to hosted and proxy Swift repositories with 1–16 root certificates")
	}
	if r.SourceRevision != 0 {
		return errors.New("source_revision is read-only")
	}
	if r.Settings.PythonIndexFormat != "" && (r.Format != "pypi" || r.Mode != "proxy" || (r.Settings.PythonIndexFormat != "auto" && r.Settings.PythonIndexFormat != "html" && r.Settings.PythonIndexFormat != "json")) {
		return errors.New("Python index format requires a PyPI proxy and auto, html or json")
	}
	if r.Settings.GitLFSFailover && (r.Format != GitLFSFormat || r.Mode != "group") {
		return errors.New("Git LFS failover requires a Git LFS group")
	}
	if len(r.Settings.PodGitArchives) > 0 && (r.Format != CocoaPodsFormat || r.Mode != "proxy" || len(r.Settings.PodGitArchives) > 16) {
		return errors.New("pod git archives require a CocoaPods proxy and at most 16 hosts")
	}
	if len(r.Settings.ModuleGitArchives) > 0 && (r.Format != TerraformFormat || r.Mode != "proxy" || len(r.Settings.ModuleGitArchives) > 16) {
		return errors.New("module git archives require a Terraform proxy and at most 16 hosts")
	}
	if r.Settings.ComposerFirstFetchPins && (r.Format != "composer" || r.Mode != "proxy") {
		return errors.New("first-fetch pins require a Composer proxy")
	}
	if len(r.Settings.MavenSignatureKeys) > 0 {
		if r.Format != "maven" || r.Mode == "group" || len(r.Settings.MavenSignatureKeys) > 16 {
			return errors.New("Maven signature keys require a hosted or proxy Maven repository and at most 16 keys")
		}
		for _, key := range r.Settings.MavenSignatureKeys {
			if _, err := crypt.OpenPGPKeyID([]byte(key)); err != nil {
				return errors.New("Maven signature keys are ASCII-armored OpenPGP public keys with an RSA or Ed25519 signing key")
			}
		}
	}
	if len(r.Settings.NPMSignatureKeys) > 0 {
		if r.Format != "npm" || r.Mode != "proxy" || len(r.Settings.NPMSignatureKeys) > 16 {
			return errors.New("npm signature keys require an npm proxy and at most 16 keys")
		}
		for n, key := range r.Settings.NPMSignatureKeys {
			if !printable(key.KeyID, 256) || slices.ContainsFunc(r.Settings.NPMSignatureKeys[:n], func(k NPMSignatureKey) bool { return k.KeyID == key.KeyID }) {
				return errors.New("name each npm signature key once by its key ID")
			}
			if _, err := crypt.ParseNPMRegistryKey(key.Key); err != nil {
				return errors.New("npm signature keys are base64 DER ECDSA P-256 public keys, as the registry lists them")
			}
		}
	}
	for format, policy := range map[string]*ProvenancePolicy{"npm": r.Settings.NPMProvenance, "pypi": r.Settings.PyPIProvenance, "maven": r.Settings.MavenSigstore} {
		if policy == nil {
			continue
		}
		// npm and PyPI policies verify what a proxy fetches; a Maven policy
		// verifies what a hosted repository or a proxy serves.
		if r.Format != format || (format == "maven" && r.Mode == "group") || (format != "maven" && r.Mode != "proxy") || len(policy.Identities) == 0 || len(policy.Identities) > 16 {
			return errors.New(format + " provenance requires a " + format + " repository of a supported mode and one to 16 publisher identities")
		}
		for _, identity := range policy.Identities {
			if !identity.Valid() {
				return errors.New("name each publisher identity by its OIDC issuer (https) and a subject prefix")
			}
		}
		if _, err := crypt.ParseSigstoreTrustedRoot([]byte(policy.TrustedRoot)); err != nil {
			return errors.New("provenance needs a Sigstore trusted_root.json with its Fulcio authorities and Rekor logs")
		}
	}
	if r.Settings.NuGetServiceIndex && (r.Format != "nuget" || r.Mode != "proxy" || len(r.Settings.DownloadSources) != 1) {
		return errors.New("NuGet service index discovery requires a NuGet proxy and one explicit package base address")
	}
	if registration := r.Settings.NuGetRegistration; registration != nil {
		if r.Format != "nuget" || r.Mode != "proxy" || registration.CredentialRef != "" && !Name.MatchString(registration.CredentialRef) {
			return errors.New("a NuGet registration resource requires a NuGet proxy")
		}
		endpoint, err := upstream.New(*registration, "")
		if err != nil {
			return err
		}
		endpoint.Close()
	}
	if search := r.Settings.NuGetSearch; search != nil {
		if r.Format != "nuget" || r.Mode != "proxy" || search.CredentialRef != "" && !Name.MatchString(search.CredentialRef) {
			return errors.New("a NuGet search resource requires a NuGet proxy")
		}
		endpoint, err := upstream.New(*search, "")
		if err != nil {
			return err
		}
		endpoint.Close()
	}
	if search := r.Settings.CargoSearch; search != nil {
		if r.Format != "cargo" || r.Mode != "proxy" || search.AllowSignedQuery || search.CredentialRef != "" && !Name.MatchString(search.CredentialRef) {
			return errors.New("a Cargo search address requires a Cargo proxy")
		}
		endpoint, err := upstream.New(*search, "")
		if err != nil {
			return err
		}
		endpoint.Close()
	}
	if (r.Format == AgentPluginsFormat || r.Format == MLFormat) && r.Name == "api" {
		return errors.New("api is reserved for the discovery and upload API")
	}
	if !Name.MatchString(r.Name) {
		return errors.New("invalid name")
	}
	if r.Mode == "" {
		r.Mode = "hosted"
	}
	if distribution := r.Settings.DebianDistribution; distribution != nil && (r.Format != "apt" || (r.Mode != "hosted" && r.Mode != "group") || !distribution.Valid()) {
		return errors.New("Debian distribution requires a hosted APT repository and a suite, component and distinct binary architectures")
	}
	if (r.Settings.Replication != nil || r.Settings.ReplicationPush != nil) && r.Mode != "hosted" {
		return errors.New("replication requires a hosted repository")
	}
	if r.Access == "" {
		r.Access = "tenant"
	}
	if r.Access != "tenant" && r.Access != "restricted" {
		return errors.New("access must be tenant or restricted")
	}
	if policy := r.Settings.MavenSnapshotPolicy; policy != "" && (r.Format != "maven" || r.Mode != "hosted" || policy != "immutable" && policy != MavenSnapshotRedeployNonunique) {
		return errors.New("Maven snapshot policy requires a hosted Maven repository and immutable or redeploy_nonunique")
	}
	if authority := r.Settings.GoChecksumAuthority; authority != nil {
		if r.Format != "go" || r.Mode != "proxy" {
			return errors.New("Go checksum authority requires a Go proxy")
		}
		if e := authority.Validate(); e != nil {
			return e
		}
	}
	if r.Format == "go" && r.Mode == "proxy" && (r.Settings.GoChecksumAuthority != nil) != r.Settings.Cache.RequireChecksum {
		return errors.New("a Go proxy verifies modules only against an explicit authority: set go_checksum_authority and cache.require_checksum together, or neither")
	}
	if verifiedGoProxy && (r.Format != "go" || r.Mode != "proxy" || r.Settings.GoChecksumAuthority == nil) {
		return errors.New("a Go proxy with a checksum authority keeps one")
	}
	if r.Mode != "hosted" && r.Format != "generic" && r.Format != "maven" && r.Format != "npm" && r.Format != "pypi" && r.Format != "oci" && r.Format != "cargo" && r.Format != "nuget" &&
		r.Format != "composer" && r.Format != "cran" && r.Format != "conda" && r.Format != HelmFormat &&
		!(r.Format == PubFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == AnsibleFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == RubyGemsFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == ConanFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == TerraformFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == SwiftFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == LuaRocksFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == GitLFSFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == HuggingFaceFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == BazelFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == PuppetFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == ChefFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == CocoaPodsFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == RPMFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == "apt" && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == APKFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == OPKGFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == HexFormat && (r.Mode == "proxy" || r.Mode == "group")) &&
		!(r.Format == P2Format && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == BowerFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!((r.Format == AgentPluginsFormat || r.Format == MLFormat || r.Format == NGCFormat) && (r.Mode == "group" || r.Mode == "proxy")) &&
		!((r.Format == VSIXFormat || r.Format == JetBrainsFormat) && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == SkillsFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == VCSFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == VagrantFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == NixFormat && (r.Mode == "group" || r.Mode == "proxy")) &&
		!(r.Format == "go" && (r.Mode == "group" || r.Mode == "proxy")) {
		return errors.New("proxy/group native adapters not yet implemented for this format")
	}
	if r.Settings.OCITokenEndpoint != nil {
		if r.Settings.OCITokenEndpoint.Authentication == "cargo-token" || r.Settings.OCITokenEndpoint.Authentication == "token" {
			return errors.New("opaque Cargo credentials require a Cargo proxy, and Token credentials an Ansible proxy")
		}
		if ref := r.Settings.OCITokenEndpoint.CredentialRef; ref != "" && !Name.MatchString(ref) {
			return errors.New("invalid OCI token credential reference")
		}
		if r.Settings.OCITokenEndpoint.AllowSignedQuery || r.Format != "oci" || r.Mode != "proxy" || r.Settings.OCITokenService == "" || len(r.Settings.OCITokenService) > 255 || strings.ContainsAny(r.Settings.OCITokenService, "\r\n\x00") {
			return errors.New("OCI token endpoint requires an OCI proxy and an exact bounded service audience")
		}
		endpoint, e := upstream.New(*r.Settings.OCITokenEndpoint, "")
		if e != nil {
			return e
		}
		endpoint.Close()
	} else if r.Settings.OCITokenService != "" {
		return errors.New("OCI token service requires its approved endpoint")
	}
	if r.Settings.NPMSearch && (r.Format != "npm" || r.Mode != "proxy") {
		return errors.New("npm_search applies to npm proxies")
	}
	if r.Mode != "group" && r.Settings.ProtectHostedNames {
		return errors.New("only a group can protect hosted names")
	}
	switch r.Mode {
	case "hosted":
		if r.Settings.Upstream != nil || len(r.Settings.Members) != 0 || len(r.Settings.DownloadSources) != 0 {
			return errors.New("hosted sources are not permitted")
		}
		if r.Settings.Replication != nil {
			if e := r.Settings.Replication.validate(r.Format); e != nil {
				return e
			}
		}
		if r.Settings.ReplicationPush != nil {
			if r.Settings.Replication != nil {
				return errors.New("a replica cannot also push")
			}
			if e := r.Settings.ReplicationPush.validate(r.Format); e != nil {
				return e
			}
		}
	case "proxy":
		if r.Settings.Upstream == nil || len(r.Settings.Members) != 0 {
			return errors.New("proxy requires exactly one upstream")
		}
		if EditorProxyFormat(r.Format) && (!strings.HasPrefix(r.Settings.Upstream.URL, "https://") || len(r.Settings.Upstream.RedirectSources) > 0) {
			return errors.New("an editor or agent plugin proxy requires one HTTPS gallery directory without redirects")
		}
		if r.Format == HexFormat {
			if _, e := crypt.HexPublicKey([]byte(r.Settings.HexPublicKey)); e != nil {
				return errors.New("a Hex proxy requires hex_public_key, the upstream registry's PEM RSA public key")
			}
		}
		if ref := r.Settings.Upstream.CredentialRef; ref != "" && !Name.MatchString(ref) {
			return errors.New("invalid credential reference")
		}
		if r.Settings.Upstream.AllowSignedQuery && r.Format != "oci" && r.Format != GitLFSFormat {
			return errors.New("signed query delivery requires an OCI or Git LFS proxy")
		}
		if r.Settings.Upstream.Authentication == "cargo-token" && r.Format != "cargo" {
			return errors.New("opaque Cargo credentials require a Cargo proxy")
		}
		if r.Settings.Upstream.Authentication == "token" && r.Format != AnsibleFormat {
			return errors.New("Token credentials require an Ansible proxy")
		}
		endpoint, e := upstream.New(*r.Settings.Upstream, "")
		if e != nil {
			return e
		}
		endpoint.Close()
		if len(r.Settings.DownloadSources) > 16 || (len(r.Settings.DownloadSources) > 0 && r.Format != "npm" && r.Format != "pypi" && r.Format != "oci" && r.Format != "cargo" && r.Format != "composer" && r.Format != GitLFSFormat && r.Format != BazelFormat && r.Format != SkillsFormat && r.Format != HuggingFaceFormat && r.Format != ChefFormat && r.Format != CocoaPodsFormat && r.Format != AnsibleFormat && r.Format != PubFormat && r.Format != HelmFormat && r.Format != NGCFormat && r.Format != TerraformFormat && r.Format != "go" && !r.Settings.NuGetServiceIndex) {
			return errors.New("download sources require npm, PyPI, OCI, Cargo, Composer, Git LFS, Bazel, Skills, Hugging Face, Chef, CocoaPods, Ansible, Pub, Helm, NVIDIA NIM, Terraform, Go or NuGet service index discovery and at most 16 explicit authorities")
		}
		authorities := map[string]bool{strings.TrimRight(r.Settings.Upstream.URL, "/") + "/": true}
		for _, source := range r.Settings.DownloadSources {
			if source.Authentication == "cargo-token" && r.Format != "cargo" {
				return errors.New("opaque Cargo credentials require a Cargo proxy")
			}
			if source.Authentication == "token" && r.Format != AnsibleFormat {
				return errors.New("Token credentials require an Ansible proxy")
			}
			// A Bazel archive URL, a Skills download, a Hub file, a Galaxy
			// artifact, a Pub archive or a Helm chart may redirect, as GitHub
			// release downloads and the Hub's, Galaxy NG's and pub servers'
			// storage do, to a signed URL on a configured host.
			if source.AllowSignedQuery && r.Format != "oci" && r.Format != GitLFSFormat && r.Format != BazelFormat && r.Format != SkillsFormat && r.Format != HuggingFaceFormat && r.Format != ChefFormat && r.Format != AnsibleFormat && r.Format != PubFormat && r.Format != HelmFormat && r.Format != NGCFormat && r.Format != "go" {
				return errors.New("signed query delivery requires an OCI, Git LFS, Bazel, Skills, Hugging Face, Chef, Ansible, Pub, Helm, NVIDIA NIM or Go proxy")
			}
			key := strings.TrimRight(source.URL, "/") + "/"
			if authorities[key] {
				return errors.New("duplicate download authority/base path")
			}
			authorities[key] = true
			if source.CredentialRef != "" && !Name.MatchString(source.CredentialRef) {
				return errors.New("invalid download credential reference")
			}
			e, e2 := upstream.New(source, "")
			if e2 != nil {
				return e2
			}
			e.Close()
		}
		// Each git archive host is fetched from: a configured source must
		// cover it, so its networks and credential apply.
		for _, prefix := range slices.Concat(r.Settings.PodGitArchives, r.Settings.ModuleGitArchives) {
			u, e := url.Parse(prefix)
			if e != nil || len(prefix) > 2048 || u.Scheme != "https" || u.Host == "" || u.Host != strings.ToLower(u.Host) || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
				u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || !strings.HasSuffix(u.Path, "/") || (u.Path != "/" && !upstream.SafePath(strings.Trim(u.Path, "/"))) {
				return errors.New("a git archive host must be a lowercase https URL prefix ending in /")
			}
			covered := false
			for authority := range authorities {
				covered = covered || strings.HasPrefix(prefix, authority)
			}
			if !covered {
				return errors.New("a git archive host must lie inside the upstream or a download source")
			}
		}
		c := r.Settings.Cache
		if c.FreshSeconds < 0 || c.FreshSeconds > 86400 || c.NegativeSeconds < 0 || c.NegativeSeconds > 3600 || c.StaleSeconds < 0 || c.StaleSeconds > 604800 {
			return errors.New("cache windows exceed configured safety bounds")
		}
		if r.Format == "cargo" || r.Format == "composer" || r.Format == "cran" || r.Format == "conda" || EditorProxyFormat(r.Format) {
			r.Settings.Cache.RequireChecksum = true
		}
	case "group":
		if r.Settings.Upstream != nil || len(r.Settings.DownloadSources) != 0 || len(r.Settings.Members) == 0 || len(r.Settings.Members) > 32 {
			return errors.New("group needs 1–32 source members")
		}
		seen := map[string]bool{}
		for _, member := range r.Settings.Members {
			if !Name.MatchString(member) || member == r.Name || seen[member] {
				return errors.New("invalid or duplicate group member")
			}
			seen[member] = true
		}
		if r.Settings.ProtectHostedNames && !mergedNameFormats[r.Format] {
			return errors.New("protect_hosted_names applies to npm, PyPI, Maven, Go and OCI groups")
		}
		if len(r.Settings.NamespaceOwners) > 128 {
			return errors.New("too many namespace owners")
		}
		for prefix, owner := range r.Settings.NamespaceOwners {
			if prefix == "" || !upstream.SafePath(strings.TrimSuffix(prefix, "/")) || !strings.HasSuffix(prefix, "/") || !seen[owner] {
				return errors.New("namespace owner must be a member and prefix must end in slash")
			}
			if r.Format == AgentPluginsFormat && !agentplugins.ValidName(strings.TrimSuffix(prefix, "/")) {
				return errors.New("agent plugin owners require a plugin name followed by a slash")
			}
			if r.Format == VSIXFormat && (!vsix.ValidID(strings.TrimSuffix(prefix, "/")) || strings.ToLower(prefix) != prefix) {
				return errors.New("extension namespace owners require a lowercase publisher.name followed by a slash")
			}
			if r.Format == JetBrainsFormat && !jetbrains.ValidID(strings.TrimSuffix(prefix, "/")) {
				return errors.New("JetBrains namespace owners require a plugin ID followed by a slash")
			}
			if r.Format == "go" {
				request, e := gomodule.ParseRequest(strings.TrimSuffix(prefix, "/") + "/@v/list")
				if e != nil || request.Operation != "list" {
					return errors.New("Go namespace owners require a canonical escaped module or parent namespace prefix")
				}
			}
			if r.Format == "cargo" {
				name := strings.TrimSuffix(prefix, "/")
				key, err := cargo.NameKey(name)
				if err != nil || key != name {
					return errors.New("Cargo namespace owners require a lowercase crate name followed by a slash")
				}
			}
			if r.Format == "nuget" {
				name := strings.TrimSuffix(prefix, "/")
				key, err := nuget.IDKey(name)
				if err != nil || key != name {
					return errors.New("NuGet namespace owners require a canonical lowercase package ID followed by a slash")
				}
			}
			if r.Format == "composer" && !composer.ValidName(strings.TrimSuffix(prefix, "/")) {
				return errors.New("Composer namespace owners require a canonical vendor/package name followed by a slash")
			}
			if r.Format == "cran" && !cran.ValidName(strings.TrimSuffix(prefix, "/")) {
				return errors.New("CRAN namespace owners require an exact case-sensitive package name followed by a slash")
			}
			if r.Format == HelmFormat && !helmchart.ValidName(strings.TrimSuffix(prefix, "/")) {
				return errors.New("Helm namespace owners require an exact chart name followed by a slash")
			}
			if r.Format == "conda" && !conda.ValidName(strings.TrimSuffix(prefix, "/")) {
				return errors.New("Conda namespace owners require an exact lowercase package name followed by a slash")
			}
			if r.Format == AnsibleFormat {
				namespace, name, collection := strings.Cut(strings.TrimSuffix(prefix, "/"), "/")
				if !galaxy.ValidName(namespace) || collection && !galaxy.ValidName(name) {
					return errors.New("Ansible namespace owners require NAMESPACE/ or NAMESPACE/NAME/")
				}
			}
			if r.Format == PuppetFormat && !puppetmod.ValidOwnerPrefix(prefix) {
				return errors.New("Puppet namespace owners require a lowercase OWNER/ or OWNER/NAME/")
			}
			if r.Format == SwiftFormat && !ValidSwiftOwnerPrefix(prefix) {
				return errors.New("Swift namespace owners require a lowercase SCOPE/ or SCOPE/NAME/")
			}
			if r.Format == LuaRocksFormat && !ValidLuaRocksOwnerPrefix(prefix) {
				return errors.New("LuaRocks namespace owners require an exact lowercase rock name followed by a slash")
			}
			if r.Format == GitLFSFormat && !ValidGitLFSOID(strings.TrimSuffix(prefix, "/")) {
				return errors.New("Git LFS owners require an exact lowercase SHA-256 object ID followed by a slash")
			}
		}
	default:
		return errors.New("invalid repository mode")
	}
	return nil
}

// hostedOnlyGroups are the formats whose groups serve hosted members only.
// A proxy member there is refused when the group is configured, instead of
// being accepted and failing every request.
var hostedOnlyGroups = map[string]bool{"apt": true, APKFormat: true, HexFormat: true, NixFormat: true,
	OPKGFormat: true, RPMFormat: true, VagrantFormat: true, JetBrainsFormat: true, VSIXFormat: true, AgentPluginsFormat: true, MLFormat: true, NGCFormat: true}

func validGroupMember(group, member Repository) bool {
	if group.Format != member.Format || member.Mode == "group" {
		return false
	}
	// Conda proxy members are admitted only through a pinned platform channel,
	// which decides package ownership over that platform and noarch together.
	return member.Mode == "hosted" || !hostedOnlyGroups[group.Format]
}

func CreateRepository(ctx context.Context, tx pgx.Tx, i Identity, r Repository) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if e := ValidateRepository(&r); e != nil {
		return e
	}
	for _, member := range r.Settings.Members {
		source, e := repositoryInTx(ctx, tx, i, member, "read")
		if e != nil {
			return e
		}
		if !validGroupMember(r, source) {
			return ErrConflict
		}
	}
	settings, e := json.Marshal(r.Settings)
	if e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, `INSERT INTO cratectl.repositories(tenant,name,format,mode,require_review,access,settings) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, i.Tenant, r.Name, r.Format, r.Mode, r.RequireReview, r.Access, settings)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

func (s *Store) MutateRepository(ctx context.Context, i Identity, repo, key, fingerprint, kind string, fn func(pgx.Tx) (any, int, error)) (Result, error) {
	return s.mutateIntentChecked(ctx, i, key, fingerprint, kind, true, func(tx pgx.Tx) error {
		r, e := repositoryInTx(ctx, tx, i, repo, "write")
		if e == nil && r.Mode != "hosted" {
			e = ErrDenied
		}
		return e
	}, fn)
}

// ProvenancePolicy names the Sigstore trusted root (a trusted_root.json, as
// Sigstore's TUF repository distributes it) and the publisher identities
// whose provenance a proxy accepts.
type ProvenancePolicy struct {
	TrustedRoot string                   `json:"trusted_root"`
	Identities  []crypt.SigstoreIdentity `json:"identities"`
}
