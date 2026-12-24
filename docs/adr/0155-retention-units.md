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
   | CocoaPods | published JSON podspec | pod name |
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
   | Conda | every build in every subdir | name |
   | Generic | file | its directory |

   ADR 0204 adds APT, RPM, APK, opkg, Vagrant, Chef, Puppet and Bazel.

   A CocoaPods archive can arrive before its podspec while a writer
   prepares a trunk push. Only publishing the podspec starts the version's
   retention clock. Its archive stays stored so restoring the podspec
   restores access to the same bytes.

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
  again once restored. The pinned micromamba saw the same for Conda.
  Approved schedules retired Composer, CRAN and Conda versions without a
  reviewed run.
- **CRAN and Conda follow-up.** At `83afd86d`, stock R 4.6.2 and
  micromamba 2.9.0 checked hosted retirement, exact restore across
  restart, scheduled retirement and collection on macOS arm64.
  [Local replay](../../evidence/2026-12-21/conda-cran-lifecycle-83afd86d-local.json)
  covers three CRAN archives and two Conda builds.
- **NuGet.** The original retention check used the native HTTP index
  without dotnet.
- **Hub objects stay current.** Hugging Face objects are shared between
  commits, so they are not retention units. Retiring a commit removes that
  revision, while the branch keeps serving its newest commit.
- **Bytes are kept.** Retirement is logical, as before.
- **Added later.** ADR 0204 covers the OS package formats and ADR 0245 Maven
  and Cargo.
- **Git LFS has no safe units.** LFS objects have no versions. The Git
  repository that knows which objects its current commits still reference
  is not hosted by cratectl. Retiring objects by age or count would break
  checkouts of current files that have not changed. Git LFS retention needs
  object reachability from the Git repository, so it is not offered.
- **Generic retention is per directory.** A generic repository has no
  package identity, so a policy keeps the newest files of each directory.
  Unrelated files that share a directory compete.
- **No stock-client retention journey yet.** Hex has units, but no journey
  exercises them. Helm's journey runs retention through the CLI against
  separate daemon and worker processes.
