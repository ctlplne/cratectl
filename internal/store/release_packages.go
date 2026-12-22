// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/bazelreg"
	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/composer"
	"ctlplne.dev/cratectl/internal/conanpkg"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/luarock"
	"ctlplne.dev/cratectl/internal/nix"
	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/tfprovider"
	"github.com/jackc/pgx/v5"
)

// releasePackages names the index-derived formats whose hosted index lists
// each package from its stored row. A release entry of one of them must be a
// package the hosted index can list; promotion copies the row with its
// validated metadata, so the stage's index lists it there.
var releasePackages = map[string]func(context.Context, Artifact) error{
	HelmFormat: func(_ context.Context, a Artifact) error {
		if strings.HasSuffix(a.Path, helmchart.ProvenanceSuffix) {
			_, err := ValidateHelmProvenanceArtifact(a)
			return err
		}
		_, err := ValidateHelmArtifact(a)
		return err
	},
	RubyGemsFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateRubyGemArtifact(a)
		return err
	},
	// A Composer proxy's first-fetch locators are not hosted distributions.
	"composer": func(_ context.Context, a Artifact) error {
		if _, ok := composer.ParseDistribution(a.Path); !ok {
			return ErrConflict
		}
		_, err := decodeComposerPackage(a)
		return err
	},
	"conda": func(_ context.Context, a Artifact) error {
		_, err := ValidateCondaArtifact(a)
		return err
	},
	"cargo": func(_ context.Context, a Artifact) error {
		_, err := CargoArtifactEntry(a)
		return err
	},
	"nuget": func(ctx context.Context, a Artifact) error {
		_, err := ValidateNuGetArtifact(ctx, a)
		return err
	},
	// One representation of a Go module version; releaseCompanionsInTx adds
	// the other two.
	"go": func(_ context.Context, a Artifact) error {
		_, err := ValidateGoModuleArtifact(a)
		return err
	},
	PubFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidatePubArtifact(a)
		return err
	},
	// A collection, a role, or a collection's signature, which
	// releasePackageEvidenceInTx adds as the collection's evidence. The
	// repository's signing key is never released: each repository's
	// administrators publish their own.
	AnsibleFormat: func(_ context.Context, a Artifact) error {
		if _, err := ValidateAnsibleArtifact(a); err == nil {
			return nil
		}
		if _, err := ValidateAnsibleRoleArtifact(a); err == nil {
			return nil
		}
		if _, _, _, ok := ParseAnsibleSignaturePath(a.Path); ok {
			return ValidateAnsibleSigningArtifact(a)
		}
		return ErrConflict
	},
	// A rockspec or a rock; releaseCompanionsInTx adds a rock's rockspec,
	// and releasePackageEvidenceInTx each file's signature.
	LuaRocksFormat: func(_ context.Context, a Artifact) error {
		if !ValidLuaRocksFile(a) {
			return ErrConflict
		}
		return nil
	},
	// A module archive, or a file of a hosted provider version;
	// releaseCompanionsInTx adds the rest of the provider version, and
	// releaseTargetPathInTx moves it to the stage's namespace.
	TerraformFormat: func(_ context.Context, a Artifact) error {
		if _, err := ValidateTerraformModuleArtifact(a); err == nil {
			return nil
		}
		_, err := ValidateTerraformProviderArtifact(a)
		return err
	},
	// A source archive with its manifests and any publisher signature; the
	// stage's own signature policy decides whether it serves it.
	SwiftFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateSwiftArtifact(a)
		return err
	},
	// A source package or a binary package of one channel.
	"cran": func(_ context.Context, a Artifact) error {
		_, err := ValidateCRANArtifact(a)
		return err
	},
	// A pod's source archive or podspec; releaseCompanionsInTx adds the
	// other.
	CocoaPodsFormat: func(_ context.Context, a Artifact) error {
		_, _, _, err := ValidatePodArtifact(a)
		return err
	},
	// A module version's source archive, or one of its patches. Its yank
	// state is a property, which promotion carries with it, and
	// releaseCompanionsInTx adds the patches its archive sealed.
	BazelFormat: func(_ context.Context, a Artifact) error {
		if !ValidBazelFile(a) {
			return ErrConflict
		}
		return nil
	},
	// A cookbook version's archive, with its inspected metadata.json.
	ChefFormat: func(_ context.Context, a Artifact) error {
		_, _, err := ValidateChefArtifact(a)
		return err
	},
	// A recipe or package revision file; releaseCompanionsInTx adds the rest
	// of its revision, and a package revision's recipe revision.
	ConanFormat: func(_ context.Context, a Artifact) error {
		_, _, err := ValidateConanArtifact(a)
		return err
	},
	// A module release's archive, with its inspected metadata.json.
	PuppetFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidatePuppetArtifact(a)
		return err
	},
	// A package tarball or one git object of its commit; the server adds a
	// named tarball's objects to the request (releaseBowerObjects).
	BowerFormat: func(_ context.Context, a Artifact) error {
		return ValidateBowerArtifact(a)
	},
	// A store path's .narinfo or its NAR; releaseCompanionsInTx adds a
	// .narinfo's NAR.
	NixFormat: func(_ context.Context, a Artifact) error {
		return ValidateNixArtifact(a)
	},
	AgentPluginsFormat: func(_ context.Context, a Artifact) error { _, err := ValidateAgentPlugin(a); return err },
	VSIXFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateVSIXArtifact(a)
		return err
	},
	JetBrainsFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateJetBrainsArtifact(a)
		return err
	},
	// One version's manifest or one of the files it names. A release names
	// the manifest, and releaseCompanionsInTx adds the files.
	NGCFormat: func(_ context.Context, a Artifact) error { return ValidateNGCArtifact(a, false) },
	MLFormat:  func(_ context.Context, a Artifact) error { return ValidateMLArtifact(a) },
	// One skill version's ZIP, with the owner its slug has at the source.
	SkillsFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateSkillsArtifact(a)
		return err
	},
	// One Git LFS object, at the path its object ID names.
	// A VCS tag's reference; its objects come with it (ADR 0183).
	VCSFormat: releaseVCSTag,
	GitLFSFormat: func(_ context.Context, a Artifact) error {
		_, err := ValidateGitLFSArtifact(a)
		return err
	},
	// A box file of one version and provider; the stage's catalog lists it.
	VagrantFormat: func(_ context.Context, a Artifact) error {
		return ValidateVagrantArtifact(a)
	},
	// A Hub revision's commit or one of its objects. A release names the
	// commit, and releaseCompanionsInTx adds every object it names.
	HuggingFaceFormat: func(_ context.Context, a Artifact) error {
		return ValidateHFArtifact(a)
	},
}

// checkReleasePackage refuses an entry its format's hosted index could not
// list.
func checkReleasePackage(ctx context.Context, format string, a Artifact) error {
	validate := releasePackages[format]
	if validate == nil {
		return nil
	}
	if validate(ctx, a) != nil {
		return fmt.Errorf("%w: %s is not a %s package a hosted index can list", ErrConflict, a.Path, format)
	}
	return nil
}

// releasePackageEvidenceInTx adds a Helm chart's provenance file, an
// Ansible collection's signature, or a LuaRocks file's signature, readable
// under current policy, as evidence of the package.
func releasePackageEvidenceInTx(ctx context.Context, tx pgx.Tx, r Repository, a ReleaseArtifact) (*ReleaseArtifact, error) {
	if r.Format == AnsibleFormat {
		return releaseAnsibleSignatureInTx(ctx, tx, r, a)
	}
	if r.Format == LuaRocksFormat {
		return releaseLuaRockSignatureInTx(ctx, tx, r, a)
	}
	if r.Format != HelmFormat || strings.HasSuffix(a.Path, helmchart.ProvenanceSuffix) {
		return nil, nil
	}
	p := a.Path + helmchart.ProvenanceSuffix
	stored, err := readArtifact(ctx, tx, r.Name, p, r.RequireReview, repositoryReadBudget(r))
	if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	provenance, err := ValidateHelmProvenanceArtifact(stored)
	if err != nil || provenance.ChartDigest != a.Digest {
		return nil, nil
	}
	return &ReleaseArtifact{Repository: a.Repository, Path: p, Digest: stored.Digest, Size: stored.Size, EvidenceFor: a.Path}, nil
}

// releaseLuaRockSignatureInTx adds a rockspec's or rock's detached
// signature as evidence while the repository serves it: readable under
// current policy and bound to the file's bytes. A stage serves it beside the
// file it signs, as the source does.
func releaseLuaRockSignatureInTx(ctx context.Context, tx pgx.Tx, r Repository, a ReleaseArtifact) (*ReleaseArtifact, error) {
	if strings.HasSuffix(a.Path, LuaRockSignatureSuffix) {
		return nil, nil
	}
	p := a.Path + LuaRockSignatureSuffix
	stored, err := readArtifact(ctx, tx, r.Name, p, r.RequireReview, repositoryReadBudget(r))
	if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if sig, err := ValidateLuaRockSignatureArtifact(stored); err != nil || sig.Signs != a.Digest {
		return nil, nil
	}
	return &ReleaseArtifact{Repository: a.Repository, Path: p, Digest: stored.Digest, Size: stored.Size, EvidenceFor: a.Path}, nil
}

// releaseAnsibleSignatureInTx adds a collection's signature as evidence
// while the repository serves it: readable under current policy, bound to
// the collection's bytes and made by the repository's current key. A stage
// serves it only under a key with the same ID that its own administrators
// publish.
func releaseAnsibleSignatureInTx(ctx context.Context, tx pgx.Tx, r Repository, a ReleaseArtifact) (*ReleaseArtifact, error) {
	namespace, name, version, ok := galaxy.ParseArtifactPath(a.Path)
	if !ok {
		return nil, nil
	}
	read := func(p string) (Artifact, bool, error) {
		stored, err := readArtifact(ctx, tx, r.Name, p, r.RequireReview, repositoryReadBudget(r))
		if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) {
			return Artifact{}, false, nil
		}
		return stored, err == nil, err
	}
	signature, ok, err := read(AnsibleSignaturePath(namespace, name, version))
	if err != nil || !ok {
		return nil, err
	}
	key, ok, err := read(AnsibleSigningKeyPath)
	if err != nil || !ok {
		return nil, err
	}
	var sig AnsibleSignature
	var current AnsibleSigningKey
	if ValidateAnsibleSigningArtifact(signature) != nil || json.Unmarshal(signature.Metadata, &sig) != nil || json.Unmarshal(key.Metadata, &current) != nil ||
		sig.Collection != a.Digest || sig.KeyID != current.KeyID {
		return nil, nil
	}
	return &ReleaseArtifact{Repository: a.Repository, Path: signature.Path, Digest: signature.Digest, Size: signature.Size, EvidenceFor: a.Path}, nil
}

// releaseCompanionsInTx adds the files a named package needs beside it at a
// stage, each read under current policy as an ordinary gated entry:
//   - A Go module version's ZIP, go.mod and info are one unit the hosted
//     proxy serves together, so a release carries all three, and they must
//     agree on the version's digests.
//   - A LuaRocks rock needs its version's rockspec, as hosted publication
//     does; a proxied rock's recorded rockspec digest must match it.
//   - A pod version is its source archive and its podspec: the CDN lists a
//     version by its podspec, which points at the archive.
//   - A Conan revision is its manifest and every file the manifest binds,
//     with the digests it bound; a package revision needs its recipe
//     revision.
//   - A Bazel module version's archive needs the patches it sealed, with
//     the bytes it sealed (ADR 0211).
func releaseCompanionsInTx(ctx context.Context, tx pgx.Tx, i Identity, named []ReleaseArtifact) ([]ReleaseArtifact, error) {
	out := slices.Clone(named)
	have := map[string]bool{}
	for _, a := range named {
		have[a.Repository+"\x00"+a.Path] = true
	}
	add := func(repo, p string) (Artifact, error) {
		stored, err := readReleaseArtifactInTx(ctx, tx, i, repo, p)
		if errors.Is(err, ErrNotFound) {
			return stored, fmt.Errorf("%w: %s/%s, which the release needs, is missing", ErrConflict, repo, p)
		}
		if err != nil {
			return stored, err
		}
		if !have[repo+"\x00"+p] {
			have[repo+"\x00"+p] = true
			out = append(out, ReleaseArtifact{Repository: repo, Path: p, Digest: stored.Digest, Size: stored.Size})
		}
		return stored, nil
	}
	bundled := map[string]bool{}
	for _, a := range named {
		r, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
		if err != nil {
			return nil, err
		}
		switch r.Format {
		case "go":
			request, err := gomodule.ParseRequest(a.Path)
			prefix := request.Coordinate.Prefix()
			if err != nil || request.Version == "" || prefix == "" {
				return nil, fmt.Errorf("%w: %s is not a Go module version", ErrConflict, a.Path)
			}
			if bundled[a.Repository+"\x00"+prefix] {
				continue
			}
			bundled[a.Repository+"\x00"+prefix] = true
			bundle := make([]Artifact, 0, 3)
			for _, kind := range []string{"info", "mod", "zip"} {
				stored, err := add(a.Repository, prefix+"."+kind)
				if err != nil {
					return nil, err
				}
				bundle = append(bundle, stored)
			}
			if _, err := validateGoModuleBundle(bundle); err != nil {
				return nil, fmt.Errorf("%w: %s/%s is not one complete module version", ErrConflict, a.Repository, prefix)
			}
		case LuaRocksFormat:
			name, version, arch, ok := luarock.ParseFileName(a.Path)
			if !ok || arch == luarock.ArchRockspec {
				continue
			}
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, err
			}
			rock, err := ValidateLuaRockArtifact(stored)
			if err != nil {
				return nil, fmt.Errorf("%w: %s is not a rock", ErrConflict, a.Path)
			}
			spec, err := add(a.Repository, luarock.FileName(name, version, luarock.ArchRockspec))
			if err != nil {
				return nil, err
			}
			if rock.Rockspec != "" && rock.Rockspec != spec.Digest {
				return nil, fmt.Errorf("%w: %s carries a different rockspec", ErrConflict, a.Path)
			}
		case ConanFormat:
			l, ok := conanpkg.ParsePath(a.Path)
			if !ok {
				return nil, fmt.Errorf("%w: %s is not a Conan revision file", ErrConflict, a.Path)
			}
			revisions := []func(file string) string{func(file string) string { return conanpkg.RecipePath(l.Reference, l.Revision, file) }}
			if l.PackageID != "" {
				revisions = append(revisions, func(file string) string {
					return conanpkg.PackagePath(l.Reference, l.Revision, l.PackageID, l.PackageRevision, file)
				})
			}
			for _, at := range revisions {
				key := a.Repository + "\x00" + at(conanpkg.ManifestFile)
				if bundled[key] {
					continue
				}
				bundled[key] = true
				manifest, err := add(a.Repository, at(conanpkg.ManifestFile))
				if err != nil {
					return nil, err
				}
				_, bound, err := ValidateConanArtifact(manifest)
				if err != nil || len(bound.Revision) == 0 {
					return nil, fmt.Errorf("%w: %s does not complete its revision", ErrConflict, at(conanpkg.ManifestFile))
				}
				for file, digest := range bound.Revision {
					stored, err := add(a.Repository, at(file))
					if err != nil {
						return nil, err
					}
					if stored.Digest != digest {
						return nil, fmt.Errorf("%w: %s differs from its revision's manifest", ErrConflict, at(file))
					}
				}
			}
		case BazelFormat:
			c, ok := bazelreg.ParseArchivePath(a.Path)
			if !ok {
				continue
			}
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, err
			}
			module, err := ValidateBazelArtifact(stored)
			if err != nil {
				return nil, fmt.Errorf("%w: %s is not a module version", ErrConflict, a.Path)
			}
			for name, integrity := range module.Patches {
				patch, err := add(a.Repository, bazelreg.PatchPath(c, name))
				if err != nil {
					return nil, err
				}
				if digest, ok := bazelreg.IntegrityDigest(integrity); !ok || patch.Digest != digest {
					return nil, fmt.Errorf("%w: %s's patch %s changed since it was sealed", ErrConflict, a.Path, name)
				}
			}
		case CocoaPodsFormat:
			c, _, ok := podspec.ParsePath(a.Path)
			if !ok {
				return nil, fmt.Errorf("%w: %s is not a pod file", ErrConflict, a.Path)
			}
			for _, p := range []string{c.ArchivePath(), c.SpecPath()} {
				if _, err := add(a.Repository, p); err != nil {
					return nil, err
				}
			}
		case TerraformFormat:
			address, version, _, ok := tfprovider.ParseFilePath(a.Path)
			if !ok {
				continue
			}
			if address.Namespace != a.Repository {
				return nil, fmt.Errorf("%w: %s keeps its upstream namespace %s; promote providers from the hosted repository that publishes them", ErrConflict, a.Path, address.Namespace)
			}
			directory := tfprovider.FilePath(address, version, "")
			if bundled[a.Repository+"\x00"+directory] {
				continue
			}
			bundled[a.Repository+"\x00"+directory] = true
			rows, err := tx.Query(ctx, `SELECT path FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) ORDER BY path COLLATE "C" LIMIT 65`, a.Repository, directory)
			if err != nil {
				return nil, err
			}
			files, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, err
			}
			roles := map[string]int{}
			for _, p := range files {
				stored, err := add(a.Repository, p)
				if err != nil {
					return nil, err
				}
				f, err := ValidateTerraformProviderArtifact(stored)
				if err != nil {
					return nil, fmt.Errorf("%w: %s is not a provider file", ErrConflict, p)
				}
				roles[f.Role]++
			}
			if len(files) > 64 || roles[tfprovider.RoleZip] == 0 || roles[tfprovider.RoleSums] != 1 || roles[tfprovider.RoleSignature] != 1 ||
				roles[tfprovider.RoleKey] != 1 || roles[tfprovider.RoleManifest] != 1 {
				return nil, fmt.Errorf("%w: %s %s is not one whole provider version", ErrConflict, address.Key(), version)
			}
		case NixFormat:
			// A release names store paths by their .narinfo; each brings the
			// NAR it names, with the SHA-256 it records.
			if _, ok := nix.NarInfoPath(a.Path); !ok {
				return nil, fmt.Errorf("%w: %s is not a .narinfo; name each store path's .narinfo, which brings its NAR", ErrConflict, a.Path)
			}
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, err
			}
			var info NixInfo
			if json.Unmarshal(stored.Metadata, &info) != nil {
				return nil, fmt.Errorf("%w: %s is not a .narinfo", ErrConflict, a.Path)
			}
			nar, err := add(a.Repository, info.NarPath)
			if err != nil {
				return nil, err
			}
			if nar.Digest != info.FileSHA256 {
				return nil, fmt.Errorf("%w: %s differs from the .narinfo that names it", ErrConflict, info.NarPath)
			}
		case MLFormat, NGCFormat:
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, err
			}
			var objects map[string]int64
			switch stored.MediaType {
			case MLManifestMedia:
				m, err := ValidateMLManifest(stored)
				if err != nil {
					return nil, err
				}
				objects = mlObjectPaths(m)
			case NGCManifestMedia:
				m, err := ValidateNGCManifest(stored, false)
				if err != nil {
					return nil, err
				}
				objects = ngcObjectPaths(m)
			}
			for _, p := range slices.Sorted(maps.Keys(objects)) {
				object, err := add(a.Repository, p)
				if err != nil {
					return nil, err
				}
				if object.Digest != path.Base(p) || object.Size != objects[p] {
					return nil, fmt.Errorf("%w: %s/%s differs from the manifest that names it", ErrConflict, a.Repository, p)
				}
			}
		case HuggingFaceFormat:
			stored, err := readReleaseArtifactInTx(ctx, tx, i, a.Repository, a.Path)
			if err != nil {
				return nil, err
			}
			prefix, commit, err := hfReleaseCommit(stored)
			if err != nil {
				return nil, err
			}
			if bundled[a.Repository+"\x00"+prefix] {
				return nil, fmt.Errorf("%w: the release names two revisions of %s in %s", ErrConflict, hfReleaseRepo(prefix), a.Repository)
			}
			bundled[a.Repository+"\x00"+prefix] = true
			for _, file := range commit.Files {
				p := HFObjectPath(prefix, file.SHA256)
				object, err := add(a.Repository, p)
				if err != nil {
					return nil, err
				}
				if object.Digest != file.SHA256 || object.Size != file.Size {
					return nil, fmt.Errorf("%w: %s/%s differs from the commit that names it", ErrConflict, a.Repository, p)
				}
			}
		}
	}
	return out, nil
}

// releasePackageTargetInTx checks one entry against its stage target before
// promotion records it there. A registry holds one spelling of each crate
// name, so a crate spelled differently at the target, or by another entry of
// the promotion (spellings), is a conflict; and a crate new to the target
// brings its source owners, so that later publications there need its
// owners as they did at the source.
func releasePackageTargetInTx(ctx context.Context, tx pgx.Tx, i Identity, format, source, target string, a Artifact, spellings map[string]string) error {
	if format == JetBrainsFormat {
		v, err := ValidateJetBrainsArtifact(a)
		if err != nil {
			return err
		}
		key := target + "\x00" + v.ID + "\x00" + v.Version
		if prior, ok := spellings[key]; ok && prior != v.Extension {
			return ErrConflict
		}
		spellings[key] = v.Extension
		return jetBrainsTarget(ctx, tx, target, v.Coordinate)
	}
	if format == SkillsFormat {
		// A skill's slug belongs to its first publisher at each repository:
		// a version promoted to a stage where another owner holds the slug
		// is refused, and one new to the stage brings its source owner.
		v, err := ValidateSkillsArtifact(a)
		if err != nil {
			return err
		}
		owner, err := skillsOwnerInTx(ctx, tx, target, v.Slug)
		if err == nil && owner != v.Owner {
			return fmt.Errorf("%w: %s's skill %s has another owner", ErrConflict, target, v.Slug)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return nil
	}
	if format != "cargo" {
		return nil
	}
	entry, err := CargoArtifactEntry(a)
	if err != nil {
		return err
	}
	prefix, err := cargo.ArtifactPrefix(entry.Name)
	if err != nil {
		return ErrConflict
	}
	key, _ := cargo.CollisionKey(entry.Name)
	if prior, ok := spellings[target+"\x00"+key]; ok && prior != entry.Name {
		return fmt.Errorf("%w: the release spells the crate %s two ways", ErrConflict, entry.Name)
	}
	spellings[target+"\x00"+key] = entry.Name
	var existing *string
	err = tx.QueryRow(ctx, `SELECT left(metadata->>'name',65) FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) ORDER BY path LIMIT 1`, i.Tenant, target, prefix).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && (existing == nil || *existing != entry.Name) {
		return fmt.Errorf("%w: %s spells the crate %s differently", ErrConflict, target, entry.Name)
	}
	_, err = tx.Exec(ctx, `INSERT INTO cratectl.cargo_crate_owners(tenant,repository,crate_key,actor)
SELECT tenant,$3,crate_key,actor FROM cratectl.cargo_crate_owners
WHERE tenant=$1 AND repository=$2 AND crate_key=$4 AND active
AND NOT EXISTS(SELECT 1 FROM cratectl.cargo_crate_owners WHERE tenant=$1 AND repository=$3 AND crate_key=$4 AND active)
ON CONFLICT(tenant,repository,crate_key,actor) DO UPDATE SET active=true`, i.Tenant, source, target, key)
	return err
}

// releasePropertiesInTx carries each promoted entry's properties to its
// stage target, keeping any value the target already holds for a key. A
// Bazel module's yank state is one.
func releasePropertiesInTx(ctx context.Context, tx pgx.Tx, stage ReleaseStage, release Release) error {
	for _, a := range release.Manifest {
		target := stage.Targets[a.Repository]
		at, err := releaseTargetPathInTx(ctx, tx, a.Repository, target, a.Path)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_properties(tenant,repository,path,key,value)
SELECT tenant,$2,$4,key,value FROM cratectl.artifact_properties WHERE repository=$1 AND path=$3
ON CONFLICT DO NOTHING`, a.Repository, target, a.Path, at); err != nil {
			return err
		}
	}
	return nil
}

// releaseTargetPathInTx is where a manifest entry is recorded at a stage
// target. A hosted Terraform provider's namespace is its repository's name,
// so a provider file moves to the target's namespace with the same bytes
// (ADR 0179); every other entry keeps its path.
func releaseTargetPathInTx(ctx context.Context, tx pgx.Tx, source, target, p string) (string, error) {
	address, version, file, ok := tfprovider.ParseFilePath(p)
	if !ok || address.Namespace != source {
		return p, nil
	}
	r, err := repositoryRowInTx(ctx, tx, target)
	if err != nil {
		return "", err
	}
	if r.Format != TerraformFormat {
		return p, nil
	}
	address.Namespace = target
	return tfprovider.FilePath(address, version, file), nil
}
