// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/cargo"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"github.com/jackc/pgx/v5"
)

var ErrRetentionInput = errors.New("invalid retention request")
var ErrRetentionChanged = errors.New("retention policy or approved plan changed")
var ErrRetentionBudget = errors.New("retention plan exceeds configured budget")
var ErrRetentionAuthorization = errors.New("retention requester authority changed")

type RetentionSettings struct {
	MinAgeSeconds int64 `json:"min_age_seconds"`
	KeepLast      int   `json:"keep_last"`
	ProtectTagged bool  `json:"protect_tagged"`
	Enabled       bool  `json:"enabled"`
	// MinIdleSeconds keeps a version while any of its files was downloaded
	// within that time (ADR 0240). Zero disables the rule.
	MinIdleSeconds int64  `json:"min_idle_seconds,omitempty"`
	Reason         string `json:"reason"`
}

func (s RetentionSettings) Validate() error {
	if s.MinAgeSeconds < 60 || s.MinAgeSeconds > 315360000 || s.KeepLast < 0 || s.KeepLast > 1000000 || s.MinIdleSeconds != 0 && (s.MinIdleSeconds < 3600 || s.MinIdleSeconds > 315360000) || !validLifecycleReason(s.Reason) || !utf8.ValidString(s.Reason) || strings.TrimSpace(s.Reason) == "" {
		return ErrRetentionInput
	}
	return nil
}

type RetentionPolicy struct {
	RetentionSettings
	Repository   string    `json:"repository"`
	Name         string    `json:"name"`
	Revision     int64     `json:"revision"`
	Actor        string    `json:"actor"`
	ConfiguredAt time.Time `json:"configured_at"`
}
type RetentionPolicyRequest struct {
	RetentionSettings
	ExpectedRevision int64 `json:"expected_revision"`
	DryRun           bool  `json:"dry_run"`
}

func retentionRepository(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	if _, e := retentionRepositoryRecord(ctx, tx, i, repo); e != nil {
		return Repository{}, e
	}
	return repositoryInTx(ctx, tx, i, repo, "write")
}
func retentionRepositoryRecord(ctx context.Context, tx pgx.Tx, i Identity, repo string) (Repository, error) {
	if i.Role != "admin" {
		return Repository{}, ErrDenied
	}
	r, e := repositoryRecordInTx(ctx, tx, i, repo, "write")
	if e != nil {
		return r, e
	}
	if _, ok := retentionUnitsByFormat[r.Format]; !ok || r.Mode == "group" || (r.Format != "oci" && r.Mode != "hosted") {
		return r, ErrRetentionInput
	}
	return r, nil
}

// retentionUnits describes what one version of a package is in a format
// (ADR 0155): the artifacts that belong to versions, the package each
// belongs to, the version it is part of and whether it was validated at
// publication. Retention keeps the newest versions of each package and
// retires older ones through the lifecycle, which every native view already
// honors. A version that spans several files (a wheel and its sdist, a Go
// module's zip, go.mod and info) is ranked by its first publication, is
// young or held while any of its files is, and retires as a whole. The
// expressions are constants over the artifacts alias a; an empty version
// makes every artifact a version of its own.
type retentionUnits struct {
	where, key, version, validated string
}

// versionOf names an artifact's version within its package.
func (u retentionUnits) versionOf() string {
	if u.version == "" {
		return "a.path"
	}
	return u.version
}

// retentionRetired is true for an artifact the lifecycle has retired.
const retentionRetired = `EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE(l.tenant,l.repository,l.path)=(a.tenant,a.repository,a.path)AND l.deleted)`

// retentionHeld is true for an artifact that a hold protects.
const retentionHeld = `EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE(l.tenant,l.repository,l.path)=(a.tenant,a.repository,a.path)AND((` + legacyHoldActive + `) OR ` + caseHoldActive + ` OR ` + matterHoldActive + `))`

// Maven paths end in ARTIFACT/VERSION/FILE.
const (
	mavenFile     = `split_part(a.path,'/',-1)`
	mavenVersion  = `split_part(a.path,'/',-2)`
	mavenArtifact = `split_part(a.path,'/',-3)`
	mavenIsBuild  = `right(` + mavenVersion + `,9)='-SNAPSHOT'`
	// mavenBuild is a snapshot file's name after ARTIFACT-VERSION-, where
	// VERSION leaves SNAPSHOT out.
	mavenBuild = `substr(` + mavenFile + `,length(` + mavenArtifact + `)+length(` + mavenVersion + `)-6)`
)

var retentionUnitsByFormat = map[string]retentionUnits{
	// A Maven version is every file of its directory named after it: the POM,
	// the main file, those with a classifier and their signatures. Each
	// snapshot version ranks its own builds (ADR 0245).
	"maven": {
		where: `split_part(a.path,'/',-4)<>'' AND a.path !~* '\.(md5|sha1|sha-?256|sha-?384|sha-?512)$' AND CASE WHEN ` + mavenIsBuild + `
 THEN starts_with(` + mavenFile + `,` + mavenArtifact + `||'-'||left(` + mavenVersion + `,-8)) AND ` + mavenBuild + ` ~ '^([0-9]{8}\.[0-9]{6}-[0-9]+|SNAPSHOT)[-.]'
 ELSE starts_with(` + mavenFile + `,` + mavenArtifact + `||'-'||` + mavenVersion + `||'.') OR starts_with(` + mavenFile + `,` + mavenArtifact + `||'-'||` + mavenVersion + `||'-') END`,
		key:       `left(a.path,length(a.path)-length(` + mavenFile + `)-1-CASE WHEN ` + mavenIsBuild + ` THEN 0 ELSE length(` + mavenVersion + `)+1 END)`,
		version:   `CASE WHEN ` + mavenIsBuild + ` THEN substring(` + mavenBuild + ` from '^(?:[0-9]{8}\.[0-9]{6}-[0-9]+|SNAPSHOT)') ELSE ` + mavenVersion + ` END`,
		validated: `true`,
	},
	"cargo": {
		where:     `a.media_type='` + cargo.MediaType + `' AND a.metadata->>'name' IS NOT NULL AND a.metadata->>'vers' IS NOT NULL`,
		key:       `a.metadata->>'name'`,
		validated: `true`,
	},
	"oci": {
		where:     `right(a.path,length('/manifests/sha256:')+64)='/manifests/sha256:'||a.digest AND length(a.path)>length('/manifests/sha256:')+64`,
		key:       `left(a.path,length(a.path)-length('/manifests/sha256:')-64)`,
		validated: `COALESCE((a.metadata->>'oci_validated')='true',false)`,
	},
	PubFormat: {
		where:     `a.media_type='` + PubArchiveMedia + `' AND a.metadata->>'name' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'name'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	HelmFormat: {
		where:     `a.media_type='` + HelmMedia + `' AND right(a.path,4)='.tgz' AND a.metadata->'chart'->>'name' IS NOT NULL`,
		key:       `a.metadata->'chart'->>'name'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	RubyGemsFormat: {
		where:     `a.media_type='` + RubyGemsMedia + `' AND a.metadata->'spec'->>'name' IS NOT NULL`,
		key:       `(a.metadata->'spec'->>'name')||' '||COALESCE(a.metadata->'spec'->>'platform','ruby')`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	AnsibleFormat: {
		where: `a.media_type='` + AnsibleCollectionMedia + `' AND a.metadata->>'namespace' IS NOT NULL AND a.metadata->>'name' IS NOT NULL`,
		// A role and a collection may share a name; their versions rank apart.
		key:       `CASE WHEN starts_with(a.path,'` + galaxy.RoleDirectory + `') THEN 'role ' ELSE '' END||(a.metadata->>'namespace')||'.'||(a.metadata->>'name')`,
		validated: `COALESCE((a.metadata->>'validated')='true',false)`,
	},
	TerraformFormat: {
		where:     `a.media_type='` + TerraformModuleMedia + `' AND a.metadata->>'system' IS NOT NULL AND a.metadata->>'name' IS NOT NULL`,
		key:       `(a.metadata->>'namespace')||'/'||(a.metadata->>'name')||'/'||(a.metadata->>'system')`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	HexFormat: {
		where:     `a.metadata->>'hex_kind'='tarball' AND a.metadata->>'name' IS NOT NULL`,
		key:       `a.metadata->>'name'`,
		validated: `COALESCE((a.metadata->>'hex_validated')='true',false)`,
	},
	BowerFormat: {
		where:     `a.media_type='` + BowerPackageMedia + `' AND a.metadata->>'bower_kind'='package'`,
		key:       `a.metadata->>'name'`,
		validated: `COALESCE((a.metadata->>'bower_validated')='true',false)`,
	},
	AgentPluginsFormat: {where: `a.media_type='` + AgentPluginMedia + `' AND a.metadata->>'name' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`, key: `a.metadata->>'name'`, validated: `COALESCE((a.metadata->>'agent_plugin_validated')='true',false)`},
	VSIXFormat: {
		where:     `a.media_type='` + VSIXMedia + `' AND a.metadata->>'id' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'id'`,
		validated: `COALESCE((a.metadata->>'vsix_validated')='true',false)`,
	},
	JetBrainsFormat: {
		where:     `a.metadata->>'id' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'id'`,
		validated: `COALESCE((a.metadata->>'jetbrains_validated')='true',false)`,
	},
	NGCFormat: {
		where:     `a.media_type='` + NGCManifestMedia + `' AND a.metadata->>'name' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `concat_ws('/',a.metadata->>'org',a.metadata->>'team',a.metadata->>'name')`,
		validated: `true`,
	},
	// A model or dataset version is its manifest; the files it names may be
	// shared with other versions and stay.
	MLFormat: {
		where:     `a.media_type='` + MLManifestMedia + `' AND a.metadata->>'name' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `(a.metadata->>'entity_type')||'/'||(a.metadata->>'name')`,
		validated: `true`,
	},
	// A skill version is one ZIP.
	SkillsFormat: {
		where:     `a.media_type='` + SkillsPackageMedia + `' AND a.metadata->>'slug' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'slug'`,
		validated: `COALESCE((a.metadata->>'skills_validated')='true',false)`,
	},
	VCSFormat: {
		where:     `a.media_type='` + VCSRefMedia + `' AND a.metadata->>'vcs_kind'='tag'`,
		key:       `a.metadata->>'git_repository'`,
		validated: `COALESCE((a.metadata->>'vcs_validated')='true',false)`,
	},
	// npm versions are tarballs; their dist-tags are tags, which a policy
	// that protects tagged versions keeps.
	"npm": {
		where:     `starts_with(a.path,(a.metadata->>'name')||'/-/') AND right(a.path,4)='.tgz' AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'name'`,
		validated: `a.metadata ? 'package'`,
	},
	// A Python version is every distribution of a normalized name and
	// version.
	"pypi": {
		where:     `a.media_type<>'` + PythonCatalogMedia + `' AND a.metadata->>'filename'=a.path AND a.metadata->>'name' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `lower(regexp_replace(a.metadata->>'name','[-_.]+','-','g'))`,
		version:   `a.metadata->>'version'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// A Go module version is its zip, go.mod and info, validated together
	// at publication.
	"go": {
		where:     `a.metadata->>'go_module_profile'='` + GoModuleProfile + `' AND a.metadata->>'module' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'module'`,
		version:   `a.metadata->>'version'`,
		validated: `true`,
	},
	// A LuaRocks version is its rockspec and rocks, with their signatures.
	LuaRocksFormat: {
		where:     `a.media_type IN('` + LuaRockspecMedia + `','` + LuaSourceRockMedia + `','` + LuaRockSignatureMedia + `') AND a.metadata->>'package' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `a.metadata->>'package'`,
		version:   `a.metadata->>'version'`,
		validated: `COALESCE((a.metadata->>'validated')='true',false)`,
	},
	SwiftFormat: {
		where:     `a.media_type='` + SwiftMedia + `' AND a.metadata->>'id' IS NOT NULL AND a.metadata->>'version' IS NOT NULL`,
		key:       `lower(a.metadata->>'id')`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	"composer": {
		where:     `a.media_type='` + ComposerMedia + `' AND starts_with(a.path,'dist/') AND a.metadata->'package'->>'name' IS NOT NULL AND a.metadata->'package'->>'version' IS NOT NULL`,
		key:       `a.metadata->'package'->>'name'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	"nuget": {
		where:     `starts_with(a.path,'nuget-packages/') AND right(a.path,6)='.nupkg' AND a.metadata->>'id_key' IS NOT NULL AND a.metadata->>'version_key' IS NOT NULL`,
		key:       `a.metadata->>'id_key'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// A CRAN version is its source package and every binary built from it.
	"cran": {
		where:     `a.metadata->'description'->>'Package' IS NOT NULL AND a.metadata->'description'->>'Version' IS NOT NULL AND a.metadata ? 'md5'`,
		key:       `a.metadata->'description'->>'Package'`,
		version:   `a.metadata->'description'->>'Version'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// A Conan version is every recipe and package revision of a reference's
	// version.
	ConanFormat: {
		where:     `starts_with(a.path,'conan/') AND a.metadata ? 'validated'`,
		key:       `split_part(a.path,'/',2)||'@'||split_part(a.path,'/',4)||'/'||split_part(a.path,'/',5)`,
		version:   `split_part(a.path,'/',3)`,
		validated: `COALESCE((a.metadata->>'validated')='true',false)`,
	},
	// A conda version is every build of it in every subdir.
	"conda": {
		where:     `a.media_type IN('application/x-bzip2','application/zip') AND a.metadata->'package'->>'name' IS NOT NULL AND a.metadata->'package'->>'version' IS NOT NULL`,
		key:       `a.metadata->'package'->>'name'`,
		version:   `a.metadata->'package'->>'version'`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// A Debian version is one pool file; each package and architecture
	// ranks apart (ADR 0204).
	"apt": {
		where:     `a.media_type='` + DebianMedia + `' AND starts_with(a.path,'pool/')`,
		key:       `split_part(a.path,'/',2)||' '||split_part(a.path,'/',4)`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// An RPM version is one package file; NAME-EPOCH:VERSION-RELEASE.ARCH
	// gives the package name and architecture, which rank apart.
	RPMFormat: {
		where:     `a.media_type='` + RPMMedia + `' AND (a.metadata->>'nevra') ~ '^.+-[0-9]+:[^:]+-[^-]+\.[^.]+$'`,
		key:       `regexp_replace(a.metadata->>'nevra','-[0-9]+:[^:]*$','')||' '||regexp_replace(a.metadata->>'nevra','^.*\.','')`,
		validated: `COALESCE((a.metadata->>'rpm_validated')='true',false)`,
	},
	// An Alpine version is one package file; its index stanza names the
	// package, and each architecture directory ranks apart.
	APKFormat: {
		where:     `a.media_type='` + APKMedia + `' AND (regexp_match(a.metadata->>'stanza','(?:^|\n)P:([^\n]+)'))[1] IS NOT NULL`,
		key:       `(regexp_match(a.metadata->>'stanza','(?:^|\n)P:([^\n]+)'))[1]||' '||split_part(a.path,'/',1)`,
		validated: `COALESCE((a.metadata->>'apk_validated')='true',false)`,
	},
	OPKGFormat: {
		where:     `a.media_type='` + OPKGMedia + `' AND a.metadata->>'name' IS NOT NULL`,
		key:       `(a.metadata->>'name')||' '||COALESCE(a.metadata->>'arch','')`,
		validated: `COALESCE((a.metadata->>'opkg_validated')='true',false)`,
	},
	// A box version is one file per provider; each provider ranks apart.
	VagrantFormat: {
		where:     `a.media_type='` + VagrantMedia + `' AND array_length(string_to_array(a.path,'/'),1)=4`,
		key:       `split_part(a.path,'/',1)||'/'||split_part(a.path,'/',2)||' '||split_part(a.path,'/',4)`,
		validated: `COALESCE((a.metadata->>'vagrant_validated')='true',false)`,
	},
	ChefFormat: {
		where:     `a.media_type='` + ChefArchiveMedia + `' AND starts_with(a.path,'cookbooks/')`,
		key:       `split_part(a.path,'/',2)`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// The podspec publishes the version. A source archive alone can be a
	// pending trunk upload and must neither count nor displace a release.
	// Retaining the archive lets a restored podspec serve the original bytes.
	CocoaPodsFormat: {
		where:     `a.media_type='` + PodSpecMedia + `' AND starts_with(a.path,'pods/') AND array_length(string_to_array(a.path,'/'),1)=4 AND split_part(a.path,'/',4)=split_part(a.path,'/',2)||'.podspec.json'`,
		key:       `split_part(a.path,'/',2)`,
		version:   `split_part(a.path,'/',3)`,
		validated: `COALESCE((a.metadata->>'pod_validated')='true',false)`,
	},
	// A Forge release is OWNER-NAME-VERSION.tar.gz; owner and name carry
	// no hyphen, so the first two hyphens bound them.
	PuppetFormat: {
		where:     `a.media_type='` + PuppetArchiveMedia + `' AND a.path ~ '^v3/files/[a-z0-9]+-[a-z][a-z0-9_]*-'`,
		key:       `(regexp_match(a.path,'^v3/files/([a-z0-9]+-[a-z][a-z0-9_]*)-'))[1]`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// A Nix store path is a version of the package its name gives, as
	// Nix's parseDrvName splits it: before the first dash a digit follows.
	// A path no kept path's closure needs is retired by its .narinfo; its
	// NAR stays stored, as an OCI manifest's blobs do (ADR 0214).
	NixFormat: {
		where:     `a.media_type='` + NixInfoMedia + `' AND a.metadata->>'store_path' LIKE '/nix/store/%'`,
		key:       `COALESCE((regexp_match(substr(a.metadata->>'store_path',45),'^(.+?)-[0-9]'))[1],substr(a.metadata->>'store_path',45))`,
		version:   `COALESCE((regexp_match(substr(a.metadata->>'store_path',45),'^.+?-([0-9].*)$'))[1],a.path)`,
		validated: `COALESCE((a.metadata->>'nix_validated')='true',false)`,
	},
	BazelFormat: {
		where:     `a.media_type='` + BazelArchiveMedia + `' AND starts_with(a.path,'archives/')`,
		key:       `split_part(a.path,'/',2)`,
		validated: `COALESCE((a.metadata->>'archive_validated')='true',false)`,
	},
	// p2 bundles, features and binaries: each id's versions, by kind. A
	// retired version leaves the indexes the repository serves (ADR 0208).
	P2Format: {
		where:     `a.media_type='` + P2Media + `' AND a.metadata->>'p2_kind' IN ('plugin','feature','binary')`,
		key:       `split_part(a.path,'/',1)||'/'||(a.metadata->>'id')`,
		validated: `COALESCE((a.metadata->>'p2_validated')='true',false)`,
	},
	// Generic files have no package identity: each directory's files are
	// the versions of one package, newest first.
	"generic": {
		where:     `a.path<>''`,
		key:       `left(a.path,length(a.path)-length(regexp_replace(a.path,'^.*/','')))`,
		validated: `true`,
	},
	// A Hub commit is a version of its branch; the objects it names are
	// shared with other commits and stay.
	HuggingFaceFormat: {
		where:     `a.media_type='` + HFCommitMedia + `' AND a.metadata->>'repo' IS NOT NULL AND a.metadata->>'branch' IS NOT NULL`,
		key:       `(a.metadata->>'type')||'/'||(a.metadata->>'repo')||'@'||(a.metadata->>'branch')`,
		validated: `true`,
	},
}

// retentionIdleKnown reports whether a format's versions are downloaded by the
// paths retention selects. A Hub commit, a model or NVIDIA manifest and a
// repository tag name files stored under other paths.
func retentionIdleKnown(format string) bool {
	return format != HuggingFaceFormat && format != MLFormat && format != NGCFormat && format != VCSFormat
}

// retentionUnitsFor reads a repository's format inside the transaction.
func retentionUnitsFor(ctx context.Context, tx pgx.Tx, repo string) (retentionUnits, string, error) {
	var format string
	if e := tx.QueryRow(ctx, `SELECT format FROM cratectl.repositories WHERE name=$1`, repo).Scan(&format); e != nil {
		return retentionUnits{}, "", e
	}
	units, ok := retentionUnitsByFormat[format]
	if !ok {
		return retentionUnits{}, format, ErrRetentionInput
	}
	return units, format, nil
}
func retentionPolicy(ctx context.Context, tx pgx.Tx, repo, name string) (RetentionPolicy, error) {
	var out RetentionPolicy
	var revision int64
	var raw []byte
	e := tx.QueryRow(ctx, `SELECT revision,configuration FROM cratectl.retention_policies WHERE repository=$1 AND name=$2`, repo, name).Scan(&revision, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if e != nil {
		return out, e
	}
	if len(raw) > 16384 || json.Unmarshal(raw, &out) != nil || out.Repository != repo || out.Name != name || out.Revision != revision || out.RetentionSettings.Validate() != nil {
		return out, ErrRetentionInput
	}
	return out, nil
}
func (s *Store) RetentionPolicy(ctx context.Context, i Identity, repo, name string) (RetentionPolicy, error) {
	var out RetentionPolicy
	e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, e := retentionRepositoryRecord(ctx, tx, i, repo); e != nil {
			return e
		}
		var e error
		out, e = retentionPolicy(ctx, tx, repo, name)
		return e
	})
	return out, e
}
func (s *Store) SetRetentionPolicy(ctx context.Context, i Identity, repo, name, key, fp string, r RetentionPolicyRequest) (Result, error) {
	if !Name.MatchString(name) || r.ExpectedRevision < 0 || r.ExpectedRevision == math.MaxInt64 || r.RetentionSettings.Validate() != nil {
		return Result{}, ErrRetentionInput
	}
	prepare := func(tx pgx.Tx) (RetentionPolicy, error) {
		out := RetentionPolicy{RetentionSettings: r.RetentionSettings, Repository: repo, Name: name, Revision: r.ExpectedRevision + 1, Actor: i.Actor}
		record, e := retentionRepository(ctx, tx, i, repo)
		if e != nil {
			return out, e
		}
		if r.MinIdleSeconds != 0 && !retentionIdleKnown(record.Format) {
			return out, ErrRetentionInput
		}
		old, e := retentionPolicy(ctx, tx, repo, name)
		if e != nil && !errors.Is(e, ErrNotFound) {
			return out, e
		}
		if old.Revision != r.ExpectedRevision {
			return out, ErrRetentionChanged
		}
		e = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.ConfiguredAt)
		return out, e
	}
	if r.DryRun {
		var out RetentionPolicy
		e := s.Tx(ctx, i, false, func(tx pgx.Tx) error { var e error; out, e = prepare(tx); return e })
		return jsonResult(out, 200, e)
	}
	return s.mutateIntentChecked(ctx, i, key, fp, "repository.retention.configured", true, func(tx pgx.Tx) error { _, e := retentionRepository(ctx, tx, i, repo); return e }, func(tx pgx.Tx) (any, int, error) {
		out, e := prepare(tx)
		if e != nil {
			return nil, 0, e
		}
		raw, e := json.Marshal(out)
		if e != nil {
			return nil, 0, e
		}
		if out.MinIdleSeconds != 0 {
			if e = startRecording(ctx, tx, i.Tenant); e != nil {
				return nil, 0, e
			}
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cratectl.retention_policies(tenant,repository,name,revision,configuration)VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant,repository,name)DO UPDATE SET revision=excluded.revision,configuration=excluded.configuration`, i.Tenant, repo, name, out.Revision, raw); e != nil {
			return nil, 0, e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cratectl.retention_revisions(tenant,repository,name,revision,configuration)VALUES($1,$2,$3,$4,$5)`, i.Tenant, repo, name, out.Revision, raw); e != nil {
			return nil, 0, e
		}
		return out, 200, nil
	})
}

type RetentionRequest struct {
	ExpectedRevision int64      `json:"expected_revision"`
	EvaluatedAt      *time.Time `json:"evaluated_at,omitempty"`
	PreviewDigest    string     `json:"preview_digest,omitempty"`
	Reason           string     `json:"reason"`
	DryRun           bool       `json:"dry_run"`
}
type RetentionItem struct {
	Ordinal           int64     `json:"ordinal"`
	Path              string    `json:"path"`
	Digest            string    `json:"digest"`
	Size              int64     `json:"size"`
	CreatedAt         time.Time `json:"created_at"`
	LifecycleRevision int64     `json:"lifecycle_revision"`
	Status            string    `json:"status"`
	Tags              []string  `json:"tags"`
	StrongParents     []string  `json:"strong_parents"`
}
type RetentionPlan struct {
	Policy         RetentionPolicy           `json:"policy"`
	SourceRevision int64                     `json:"source_revision"`
	EvaluatedAt    time.Time                 `json:"evaluated_at"`
	ExpiresAt      time.Time                 `json:"expires_at"`
	Reason         string                    `json:"reason"`
	Targets        int                       `json:"targets"`
	Eligible       int                       `json:"eligible"`
	Items          []RetentionItem           `json:"items,omitempty"`
	Digest         string                    `json:"preview_digest"`
	BytesReclaimed int64                     `json:"bytes_reclaimed"`
	Schedule       *RetentionScheduleReceipt `json:"schedule,omitempty"`
}

func retentionStatus(policy RetentionPolicy, state ArtifactStatePreview, created time.Time, rank int64, validated bool, used, evaluated time.Time) string {
	switch {
	case state.Current.Deleted:
		return "already_retired"
	case state.Current.Held:
		return "held"
	case !validated:
		return "unvalidated"
	case len(state.StrongParents) > 0:
		return "referenced"
	case policy.ProtectTagged && len(state.Tags) > 0:
		return "tagged"
	case rank <= int64(policy.KeepLast):
		return "newest"
	case created.After(evaluated.Add(-time.Duration(policy.MinAgeSeconds) * time.Second)):
		return "young"
	case policy.MinIdleSeconds > 0 && used.After(evaluated.Add(-time.Duration(policy.MinIdleSeconds)*time.Second)):
		return "in_use"
	default:
		return "eligible"
	}
}
func retentionPreview(ctx context.Context, tx pgx.Tx, i Identity, repo, name string, r RetentionRequest, budget int) (RetentionPlan, error) {
	out := RetentionPlan{Items: []RetentionItem{}, Reason: r.Reason}
	if budget < 1 || budget > 10000 || r.ExpectedRevision < 1 || !validLifecycleReason(r.Reason) || !utf8.ValidString(r.Reason) || strings.TrimSpace(r.Reason) == "" {
		return out, ErrRetentionInput
	}
	record, e := retentionRepository(ctx, tx, i, repo)
	if e != nil {
		return out, e
	}
	out.SourceRevision = record.SourceRevision
	out.Policy, e = retentionPolicy(ctx, tx, repo, name)
	if e != nil {
		return out, e
	}
	if out.Policy.Revision != r.ExpectedRevision || !out.Policy.Enabled {
		return out, ErrRetentionChanged
	}
	var now time.Time
	if e = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return out, e
	}
	out.EvaluatedAt = now.UTC()
	if r.EvaluatedAt != nil {
		out.EvaluatedAt = r.EvaluatedAt.UTC()
	}
	out.ExpiresAt = out.EvaluatedAt.Add(5 * time.Minute)
	if out.EvaluatedAt.After(now) || !out.ExpiresAt.After(now) {
		return out, ErrRetentionChanged
	}
	units := retentionUnitsByFormat[record.Format]
	// A version's first publication orders it among its package's versions,
	// counting retired files so that retiring part of a version never makes
	// it newer; only versions with a current file count.
	rows, e := tx.Query(ctx, `WITH `+releasedNow+` SELECT path,digest,size,created_at,validated,version_last,version_used,version_held,version_released,dense_rank() OVER(PARTITION BY unit_key ORDER BY version_first DESC,unit_version DESC) FROM (SELECT a.path,a.digest,a.size,a.created_at,`+units.validated+` AS validated,`+units.key+` AS unit_key,`+units.versionOf()+` AS unit_version,min(a.created_at) OVER versions AS version_first,max(a.created_at) OVER versions AS version_last,max(d.last_at) OVER versions AS version_used,bool_or(`+retentionHeld+`) OVER versions AS version_held,bool_or(`+releasedFile("a")+`) OVER versions AS version_released,`+retentionRetired+` AS retired FROM cratectl.artifacts a LEFT JOIN cratectl.artifact_downloads d ON (d.tenant,d.repository,d.path)=(a.tenant,a.repository,a.path) WHERE a.repository=$1 AND `+units.where+` WINDOW versions AS(PARTITION BY `+units.key+`,`+units.versionOf()+`)) v WHERE NOT retired ORDER BY path LIMIT $2`, repo, budget+1)
	if e != nil {
		return out, e
	}
	type candidate struct {
		item      RetentionItem
		validated bool
		last      time.Time
		rank      int64
		// used is the last download of any file of the version.
		used *time.Time
		// held is true if a hold protects any file of the version, and released
		// if a release needs one.
		held, released bool
	}
	candidates := []candidate{}
	for rows.Next() {
		var c candidate
		if e = rows.Scan(&c.item.Path, &c.item.Digest, &c.item.Size, &c.item.CreatedAt, &c.validated, &c.last, &c.used, &c.held, &c.released, &c.rank); e != nil {
			rows.Close()
			return out, e
		}
		candidates = append(candidates, c)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return out, e
	}
	if len(candidates) > budget {
		return out, ErrRetentionBudget
	}
	// Downloads before recording began are unknown, so idle time starts there.
	recorded := now
	if out.Policy.MinIdleSeconds > 0 {
		if e = tx.QueryRow(ctx, `SELECT COALESCE((SELECT since FROM cratectl.download_recording),clock_timestamp())`).Scan(&recorded); e != nil {
			return out, e
		}
	}
	bytes := 0
	for n, c := range candidates {
		input := ArtifactStateRequest{Action: "hold", Path: c.item.Path, Digest: c.item.Digest, Reason: r.Reason}
		state, e := artifactStateInTx(ctx, tx, repo, c.item.Path)
		if e != nil {
			return out, e
		}
		input.ExpectedRevision = state.Revision
		preview, e := artifactStatePreview(ctx, tx, i, repo, input, 128)
		if e != nil {
			return out, e
		}
		item := c.item
		item.Ordinal = int64(n + 1)
		item.LifecycleRevision = state.Revision
		item.Tags = preview.Tags
		item.StrongParents = preview.StrongParents
		var used time.Time
		if out.Policy.MinIdleSeconds > 0 {
			if used = recorded; c.used != nil && c.used.After(used) {
				used = *c.used
			}
		}
		item.Status = retentionStatus(out.Policy, preview, c.last, c.rank, c.validated, used, out.EvaluatedAt)
		if item.Status == "eligible" && c.held {
			item.Status = "held"
		} else if item.Status == "eligible" && c.released {
			item.Status = "referenced"
		}
		if item.Status == "eligible" && record.Format == NixFormat {
			referenced, e := nixReferencedInTx(ctx, tx, repo, item.Path)
			if e != nil {
				return out, e
			}
			if referenced {
				item.Status = "referenced"
			}
		}
		raw, e := json.Marshal(item)
		if e != nil {
			return out, e
		}
		bytes += len(raw)
		if len(raw) > 16384 || bytes > 8<<20 {
			return out, ErrRetentionBudget
		}
		if item.Status == "eligible" {
			out.Eligible++
		}
		out.Items = append(out.Items, item)
	}
	out.Targets = len(out.Items)
	raw, e := json.Marshal(out)
	if e != nil {
		return out, e
	}
	out.Digest = crypt.Digest(raw)
	return out, nil
}
func (s *Store) StartRetention(ctx context.Context, i Identity, repo, name, key, fp string, r RetentionRequest, budget int) (Result, error) {
	if !Name.MatchString(name) {
		return Result{}, ErrRetentionInput
	}
	if r.DryRun {
		var out RetentionPlan
		e := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
			var e error
			out, e = retentionPreview(ctx, tx, i, repo, name, r, budget)
			return e
		})
		return jsonResult(out, 200, e)
	}
	if r.EvaluatedAt == nil || !uploadDigest.MatchString(r.PreviewDigest) || i.CredentialHash == "" {
		return Result{}, ErrRetentionInput
	}
	return s.mutateIntentChecked(ctx, i, key, fp, "repository.retention.requested", true, func(tx pgx.Tx) error { _, e := retentionRepository(ctx, tx, i, repo); return e }, func(tx pgx.Tx) (any, int, error) {
		out, e := retentionPreview(ctx, tx, i, repo, name, r, budget)
		if e != nil {
			return nil, 0, e
		}
		if out.Digest != r.PreviewDigest {
			return nil, 0, ErrRetentionChanged
		}
		task := "retention-" + crypt.Digest([]byte(i.Actor+"\x00"+key+"\x00"+fp))
		value, e := admitRetention(ctx, tx, i, out, task)
		return value, 202, e
	})
}

// admitRetention is shared by exact one-time approval and explicitly authorized
// scheduled capture. The caller commits its journal and receipt in this transaction.
func admitRetention(ctx context.Context, tx pgx.Tx, i Identity, out RetentionPlan, task string) (map[string]any, error) {
	policy, e := queuePolicy(ctx, tx, i.Tenant, "maintenance")
	if e != nil {
		return nil, e
	}
	if e = queueRoom(ctx, tx, policy, 1); e != nil {
		return nil, e
	}
	seq, e := nextEventSequence(ctx, tx, i)
	if e != nil {
		return nil, e
	}
	id := (Job{Sequence: seq, Task: task}).ID()
	summary := out
	summary.Items = nil
	raw, e := json.Marshal(summary)
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO cratectl.jobs(tenant,sequence,task,queue,kind,payload)VALUES($1,$2,$3,'maintenance','repository.retention',$4)`, i.Tenant, seq, task, raw); e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO cratectl.retention_runs(tenant,sequence,task,repository,name,revision,plan,requester_actor,requester_hash)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, i.Tenant, seq, task, out.Policy.Repository, out.Policy.Name, out.Policy.Revision, raw, i.Actor, i.CredentialHash); e != nil {
		return nil, e
	}
	for _, item := range out.Items {
		raw, e := json.Marshal(item)
		if e != nil {
			return nil, e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cratectl.retention_items(tenant,sequence,task,ordinal,target)VALUES($1,$2,$3,$4,$5)`, i.Tenant, seq, task, item.Ordinal, raw); e != nil {
			return nil, e
		}
	}
	return map[string]any{"job": id, "repository": out.Policy.Repository, "plan": summary, "bytes_reclaimed": 0}, nil
}
