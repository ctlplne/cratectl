# 0155: Retention for every format with package versions

Status: accepted. Local macOS ARM64 evidence; no Linux replay yet.

## Problem

Retention policies (keep the newest N versions, retire older ones past a
minimum age) applied only to OCI repositories, where a manifest is a
version of an image. Most formats' rows ask for retention, and the
mechanics are the same: preview, an approved run, a worker that re-checks
each target and retires it through the lifecycle. Every native view
already hides retired artifacts.

## Decision

1. **Retention units.** A format's retention units say what one version of a
   package is. Each unit is a fixed SQL condition selecting the version
   files, a package key, an optional version key and the format's
   validation flag:

   | Format | Version | Package |
   |---|---|---|
   | OCI | manifest | image (unchanged) |
   | Pub | archive | name |
   | Helm | `.tgz` chart | chart name |
   | RubyGems | gem | name and platform |
   | Ansible | collection | namespace and name |
   | Terraform | module | namespace, name and system |
   | Hex | tarball | name |
   | Bower | package | name |
   | VCS | release tag | git repository |
   | npm | tarball | name |
   | Swift | source archive | identifier, case-insensitive |
   | PyPI | all of its distributions | normalized name |
   | Go | zip, `go.mod` and info | module path |
   | LuaRocks | rockspec and rocks | package |
   | Composer | dist archive | package name |
   | NuGet | nupkg | normalized ID |
   | CRAN | source package and every binary | package |
   | Conan | every recipe and package revision of a version | name, user and channel |
   | Hugging Face | commit | repository and branch |

2. **Versions that span several files.** A version is ordered among its
   package's versions by its first file's publication, counting retired
   files. Retiring part of a version therefore never makes it newer. Only
   versions with a current file count. A version is young while any of its
   files is, and every eligible file of it is retired.
3. **Planning and execution.** The preview ranks each package's versions
   newest first. The worker re-reads each target and re-ranks its version
   before retiring the file. A target that is no longer a version of its
   format is reported as changed, never retired. Statuses (held, tagged,
   newest, young, unvalidated, eligible) are unchanged.
4. **Tags.** An npm version's dist-tags are its tags: lifecycle previews
   list them, and a policy that protects tagged versions keeps every version
   a dist-tag names.
5. **Scope.** OCI keeps hosted and proxy retention. The other formats are
   retained in hosted repositories only, because a proxy's cache is
   governed by its freshness policy.

## Consequences

- **Proven with stock clients.** Retired versions became unavailable to
  stock dart, gem, ansible-galaxy, bower, git, OpenTofu, npm, pip, go,
  luarocks, SwiftPM, conan, hf, composer and helm, and became available
  again once restored. Approved schedules retired Composer and CRAN
  versions without a reviewed run.
- **Proven over HTTP only.** CRAN and NuGet were checked through their
  native indexes over HTTP, without stock R or dotnet.
- **Hub objects stay current.** Hugging Face objects are shared between
  commits, so they are not retention units. Retiring a commit removes that
  revision, while the branch keeps serving its newest commit.
- **Bytes are kept.** Retirement is logical, as before.
- **Not covered yet.** Maven, Cargo, Conda and the OS package formats need
  their own units. Git LFS objects have no versions.
- **No stock-client retention journey yet.** Hex has units, but no journey
  exercises them. Helm's journey runs retention through the CLI against
  separate daemon and worker processes.
