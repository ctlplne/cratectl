# 0210: Terraform proxies cache modules kept in git

Status: accepted. Local macOS ARM64 evidence with stock OpenTofu 1.12.6,
against a local registry and git host and against registry.opentofu.org,
registry.terraform.io and GitHub. Linux replay pending.

## Problem

Public registries keep most modules in git. For
`cloudposse/label/null 0.25.0`, registry.terraform.io and
registry.opentofu.org both answer the download location
`git::https://github.com/cloudposse/terraform-null-label?ref=<commit>`: a
go-getter git location on another host. A Terraform proxy accepted only
plain `.tar.gz` locations inside its upstream (ADR 0102), so it could not
serve these modules. Cloning git repositories would put a git client, its
transports and submodules behind every proxy.

## Decision

1. **Setting.** A Terraform proxy may name `module_git_archives`: up to 16
   lowercase https URL prefixes of git hosts with GitHub's archive layout.
   - Each prefix must lie inside the upstream or a download source.
   - Terraform proxies now accept download sources, for git hosts and the
     hosts they redirect to, such as `codeload.github.com`.
2. **Locations.** A location of the form
   `git::https://HOST/OWNER/REPO[.git][//DIR]?ref=REF` under one of those
   prefixes is fetched as the host's archive of REF:
   - a full commit ID as `/archive/COMMIT.tar.gz`;
   - any other ref as the tag `/archive/refs/tags/REF.tar.gz`. A branch is
     never followed, because it moves; a branch name that is no tag 404s.
   - Other query parameters, ssh, embedded credentials, unsafe directories
     and other hosts remain `upstream_terraform_location_unsupported`.

   The archive is fetched through the upstream and download sources, and
   redirects are followed only into them. The rules are shared with
   CocoaPods' git archives (ADR 0121).
3. **Inspection.** The archive must hold one top directory and nothing
   beside it. The commit's pax global header is skipped.
   - The module is DIR inside the top directory, or the top directory itself.
   - It must hold a `.tf` or `.tf.json` file, under the publication rules:
     regular files and directories only, contained unique names, and the
     existing bounds.
   - The stored record keeps the git location as `source` and the module's
     directory in the archive as `dir`.
4. **Downloads.** The download location is the usual grant followed by
   go-getter's `//dir`, so stock clients extract the archive and use that
   directory. The archive's bytes are the host's, cached once and never
   fetched again, under the proxy's usual policy, review and lifecycle.

## Consequences

- Terraform proxies serve public modules kept on GitHub, and on other hosts
  with GitHub's archive layout, without running git.
- An archive has no submodules or LFS objects. A module that needs them
  fails like any other unsupported module.
- GitLab and other archive layouts are not mapped. Locations on object
  stores, Mercurial and other go-getter forms stay unsupported.
- Evidence:
  - `TestTerraformProxyCachesGitModulesWithStockOpenTofu` covers a commit
    and a tag with a module directory through a GitHub-shaped local host
    that redirects as GitHub does. It also covers the controls: a ref that
    is no tag, a host outside the prefixes, a proxy without them, and a
    denial.
  - `TestTerraformProxyOfThePublicRegistriesServesGitModulesWithStockOpenTofu`
    shows each cached archive equal to GitHub's own.
