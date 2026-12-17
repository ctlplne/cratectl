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
   artifacts, a package key, and the format's validation flag:
   - **OCI:** manifests by image, unchanged.
   - **Pub:** archives by name.
   - **Helm:** `.tgz` charts by chart name.
   - **RubyGems:** gems by name and platform.
   - **Ansible:** collections by namespace and name.
   - **Terraform:** modules by namespace, name and system.
   - **Hex:** tarballs by name.
   - **Bower:** packages by name.
   - **VCS:** release tags by git repository.
2. **Planning and execution.** The preview ranks each package's versions
   newest first. The worker re-reads each target and re-ranks it within its
   package before retiring it. A target that is no longer a version of its
   format is reported as changed, never retired. Statuses (held, newest,
   young, unvalidated, eligible) are unchanged.
3. **Scope.** OCI keeps hosted and proxy retention. The other formats are
   retained in hosted repositories only, because a proxy's cache is
   governed by its freshness policy.

## Consequences

- **Proven with stock clients.** Retired versions disappear for stock dart,
  gem, ansible-galaxy, bower and git, until restored.
- **Bytes are kept.** Retirement is logical, as before.
- **Not covered yet.** Formats whose versions span several artifacts
  (Maven, PyPI, npm tarballs with their packuments, Conan, LuaRocks, Swift,
  Hugging Face) need their own units.
- **Helm and Terraform.** These have units but no stock-client retention
  journey yet.
