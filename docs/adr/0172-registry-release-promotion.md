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
- OpenVox 9.5.0 (Puppet).

No Linux replay yet. No schema change.

## Problem

Releases promoted generic, Maven, PyPI, npm, OCI, Helm, RubyGems,
Composer and conda content (ADR 0163, 0166). GOAL section 8 asks for
format-aware promotion across the supported formats. The hosted indexes of
Cargo, NuGet, Go, Pub, Ansible collections, LuaRocks, Terraform modules,
Swift, CRAN, CocoaPods, Bazel, Chef, Conan and Puppet are derived from
stored rows, as Helm's is. Some still have something a
plain copy would get wrong:

- A Go module version is three files that the proxy protocol serves
  together.
- A LuaRocks rock is published against its rockspec.
- A pod version is an archive and a podspec.
- A Conan revision is a manifest and the files it binds, and a package
  revision belongs to a recipe revision.
- A Bazel module's yank state is an artifact property.
- A Cargo registry holds one spelling of each crate name and keeps crate
  owners beside the crates.

## Decision

1. **Index-listable entries only.** Each entry must pass its format's
   hosted validator:
   - a crate carries a validated index entry whose checksum is its digest;
   - a NuGet package carries a validated, inspected manifest;
   - a Go entry is one representation of a validated module bundle;
   - a Dart archive, Galaxy collection, rock or rockspec, Terraform module
     archive, Swift source archive, CRAN source or binary package, pod
     archive or podspec, Bazel module archive, Chef cookbook archive,
     Conan revision file, or Puppet module release carries its inspected
     metadata.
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
3. **Crate spelling.** Promotion refuses a crate that the stage's registry,
   or another entry of the same promotion, already spells differently
   (`foo-bar` against `foo_bar`). Otherwise the stage's index would serve
   neither spelling.
4. **Crate owners.** A crate new to the stage's registry brings its active
   source owners. Later publications and yanks there then need an owner,
   as they did at the source. A stage that already has owners for the crate
   keeps them.
5. **Properties.** Promotion carries each entry's artifact properties to
   its target path. Values the stage already holds for a key are kept.
   This includes a Bazel module's yank state and properties a deploy set.
6. **Visible conflicts.** A promotion the stage cannot take returns
   `409 release_conflict` with the reason. This covers a spelling conflict
   and different bytes at a promoted coordinate. The outcome is kept on the
   release as `failed`, like a byte-verification failure.

## Consequences

- Owners copied to a stage stay there. Removing a source owner later does
  not remove them at the stage.
- A Go module's checksum-database entries are not involved, because hosted
  modules are private (`GONOSUMDB`).
- Terraform provider versions are not promotable. A provider's namespace
  is its repository's name, so its files would need new paths at the
  stage. That is a mapping, not a copy of the release's exact paths.
- Properties carried to a stage are a snapshot at promotion. Later changes
  at the source do not follow them.
- Ansible roles and collection signatures, Conan metadata files, and
  Hugging Face and the remaining formats are not promotable yet. A
  Hugging Face branch is a chain of commits, so promoting one needs a
  decision on the stage's branch history. Hex, Debian, RPM
  and Alpine serve indexes the customer signs. Promoting to them needs the
  customer's re-signed index, because cratectl does not sign. The signed package indexes of Debian, RPM and Alpine are the
  customer's to publish, because cratectl does not sign (GOAL 4.1).
