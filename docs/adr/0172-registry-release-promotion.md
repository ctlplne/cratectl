# 0172: Release promotion for registry formats

Status: accepted. Local macOS ARM64 evidence and real PostgreSQL, with:

- stock cargo 1.100.0;
- dotnet SDK 10.0.403;
- the project's go command and curl;
- Dart 3.14.2;
- ansible-galaxy;
- luarocks;
- OpenTofu 1.12.6;
- Swift 6.4;
- R 4.6.2;
- CocoaPods 1.17.0;
- Bazel 9.3.3;
- Berkshelf 8.1.31;
- Conan 2.35.0;
- OpenVox 9.5.0 (Puppet);
- Vagrant 2.4.9 and Nix 2.32.4, each in a container;
- bower 1.8.14;
- git-lfs 3.8.1;
- ClawHub 0.28.0;
- ansible-galaxy with stock gpg for collection signatures.

No Linux replay yet. No schema change.

## Problem

Releases promoted generic, Maven, PyPI, npm, OCI, Helm, RubyGems,
Composer and conda content (ADR 0163, 0166). GOAL section 8 asks for
format-aware promotion across the supported formats. The hosted indexes of
Cargo, NuGet, Go, Pub, Ansible collections, LuaRocks, Terraform modules,
Swift, CRAN, CocoaPods, Bazel, Chef, Conan and Puppet are derived from
stored rows, as Helm's is. So are Vagrant box catalogs, Bower registries,
Git LFS object stores, skill registries and Nix binary caches. Some still
have something a plain copy would get wrong:

- A Go module version is three files that the proxy protocol serves
  together.
- A LuaRocks rock is published against its rockspec.
- A pod version is an archive and a podspec.
- A Conan revision is a manifest and the files it binds, and a package
  revision belongs to a recipe revision.
- A Bazel module's yank state is an artifact property.
- A Cargo registry holds one spelling of each crate name and keeps crate
  owners beside the crates.
- Bower fetches a version through the git objects of its commit.
- A Nix store path is a `.narinfo` and the NAR it names.
- A skill's slug belongs to its first publisher at each repository.

## Decision

1. **Index-listable entries only.** Each entry must pass its format's
   hosted validator:
   - a crate carries a validated index entry whose checksum is its digest;
   - a NuGet package carries a validated, inspected manifest;
   - a Go entry is one representation of a validated module bundle;
   - a Dart archive, Galaxy collection or role, rock or rockspec, Terraform module
     archive, Swift source archive, CRAN source or binary package, pod
     archive or podspec, Bazel module archive, Chef cookbook archive,
     Conan revision file, Puppet module release, Vagrant box, Bower
     tarball or git object, skill version, or Nix `.narinfo` or NAR
     carries its inspected metadata;
   - a Git LFS object is stored at the path its object ID names.
     A Swift release keeps any publisher signature. The stage's own
     signature policy decides whether it is served.

   Proxy-cached copies pass under the same rules. Promotion copies each
   row with its metadata, so the stage's index lists it. That metadata
   includes a NuGet package's listing state and a crate's yank state.
2. **Companions.** Some entries bring other files as ordinary gated
   entries, not evidence, each read under current policy:
   - An entry that names any of a Go module version's ZIP, `go.mod` or
     `.info` records all three, and they must agree on the version's
     digests.
   - A rock records its version's rockspec. A proxied rock's recorded
     rockspec digest must match it.
   - A pod archive or podspec records both.
   - A Conan revision file records its revision's manifest and every file
     the manifest binds, each with the digest it bound. A package
     revision's file also records its recipe revision the same way.
   - A Bower package tarball records the git objects of its commit, and
     no other version's. The server derives them from the stored tarball
     with the same deterministic build that publication used.
   - A Nix `.narinfo` records the NAR it names, with the SHA-256 it
     records. A release names each store path of a closure by its
     `.narinfo`; a NAR alone is refused.
   - A hosted Bazel archive records the patches it sealed, with the bytes
     it sealed (ADR 0211).
3. **Crate spelling.** Promotion refuses a crate that the stage's registry,
   or another entry of the same promotion, already spells differently
   (`foo-bar` against `foo_bar`). Otherwise the stage's index would serve
   neither spelling.
4. **Crate owners.** A crate new to the stage's registry brings its active
   source owners. Later publications and yanks there then need an owner,
   as they did at the source. A stage that already has owners for the crate
   keeps them.
5. **Collection signatures and keys.** A Galaxy collection's signature
   joins the release as the collection's evidence while the source serves
   it: bound to the collection's bytes and made by the source's current
   key. Promotion records it at the stage. A repository's signing key is
   never released, because publishing it is an administrator's act at
   each repository. So the stage serves the signature only once its own
   administrators publish a key with the same ID.
   A LuaRocks file's detached signature joins the release the same way,
   as the file's evidence, while the source serves it bound to the file's
   bytes (ADR 0209). The stage serves it beside the file, with no key to
   publish: LuaRocks clients verify with their own keyrings.
6. **Skill owners.** A version promoted to a stage where another owner
   holds its slug is refused. A version new to the stage brings its source
   owner, so only that owner publishes the slug there.
7. **Properties.** Promotion carries each entry's artifact properties to
   its target path. Values the stage already holds for a key are kept.
   This includes a Bazel module's yank state and properties a deploy set.
8. **Visible conflicts.** A promotion the stage cannot take returns
   `409 release_conflict` with the reason. This covers a spelling conflict
   and different bytes at a promoted coordinate. The outcome is kept on the
   release as `failed`, like a byte-verification failure.

## Consequences

- Owners copied to a stage stay there. Removing a source owner later does
  not remove them at the stage.
- A Go module's checksum-database entries are not involved, because hosted
  modules are private (`GONOSUMDB`).
- Terraform provider versions take the stage's namespace (ADR 0179).
- Properties carried to a stage are a snapshot at promotion. Later changes
  at the source do not follow them.
- Hugging Face revisions follow ADR 0178.
- Conan metadata files are not promotable yet. VCS tags follow ADR 0183:
  a tag's closure can exceed a release's 1000 entries, so the release keeps
  it beside the manifest.
- Hex, Debian, RPM and Alpine serve indexes the customer signs. Promoting
  to them needs the customer's re-signed index, because cratectl does not
  sign (GOAL 4.1).
