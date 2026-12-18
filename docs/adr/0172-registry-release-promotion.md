# 0172: Release promotion for Cargo, NuGet and Go

Status: accepted. Local macOS ARM64 evidence with stock cargo 1.100.0,
dotnet SDK 10.0.403, the project's go command and curl, and real
PostgreSQL. No Linux replay yet. No schema change.

## Problem

Releases promoted generic, Maven, PyPI, npm, OCI, Helm, RubyGems,
Composer and conda content (ADR 0163, 0166). GOAL section 8 asks for
format-aware promotion across the supported formats. Cargo, NuGet and Go
hosted indexes are derived from stored rows, as Helm's is. Each still has
something a plain copy would get wrong:

- A Go module version is three files that the proxy protocol serves
  together.
- A Cargo registry holds one spelling of each crate name and keeps crate
  owners beside the crates.

## Decision

1. **Index-listable entries only.** A crate must carry a validated index
   entry whose checksum is its digest. A NuGet package must carry a
   validated, inspected manifest. A Go entry must be one representation of
   a validated module bundle. Proxy-cached copies pass under the same
   rules. Promotion copies each row with its metadata, so the stage's index
   lists it. That metadata includes a NuGet package's listing state and a
   crate's yank state.
2. **Go bundles.** A release entry that names any of a module version's
   ZIP, `go.mod` or `.info` records all three. Each is read under current
   policy, and the three must agree on the version's digests. They are
   ordinary gated entries, not evidence.
3. **Crate spelling.** Promotion refuses a crate that the stage's registry,
   or another entry of the same promotion, already spells differently
   (`foo-bar` against `foo_bar`). Otherwise the stage's index would serve
   neither spelling.
4. **Crate owners.** A crate new to the stage's registry brings its active
   source owners. Later publications and yanks there then need an owner,
   as they did at the source. A stage that already has owners for the crate
   keeps them.
5. **Visible conflicts.** A promotion the stage cannot take returns
   `409 release_conflict` with the reason. This covers a spelling conflict
   and different bytes at a promoted coordinate. The outcome is kept on the
   release as `failed`, like a byte-verification failure.

## Consequences

- Owners copied to a stage stay there. Removing a source owner later does
  not remove them at the stage.
- A Go module's checksum-database entries are not involved, because hosted
  modules are private (`GONOSUMDB`).
- Pub, Hex, LuaRocks, Terraform, Swift, CRAN, Conan, Puppet, Ansible,
  Hugging Face, Debian, RPM and the remaining formats are not promotable
  yet.
