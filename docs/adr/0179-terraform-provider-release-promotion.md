# 0179: Promoted Terraform providers take the stage's namespace

Status: accepted. Local macOS ARM64 evidence with stock OpenTofu 1.13.9,
HashiCorp Terraform 1.17.2 and real PostgreSQL. No Linux replay yet. No
schema change.

## Problem

ADR 0172 promoted Terraform modules but refused provider versions. A
hosted repository's name is its provider namespace (ADR 0085), so its
provider files are stored as `providers/NAMESPACE/TYPE/VERSION/FILE`, and
clients address the provider as `HOST/NAMESPACE/TYPE`. A provider version
promoted from `builds` to `prod` cannot keep its paths: `prod` serves only
its own namespace.

Terraform records a provider's full source address in configurations, lock
files and state. So a provider served under another namespace is, to
Terraform, a different provider. Its bytes are the same: the publisher's
`SHA256SUMS` names the zips by file name only, and its signature covers
that list.

## Decision

1. **A release can name any file of a hosted provider version.** The
   release records the whole version: every platform zip, `SHA256SUMS`,
   its signature, the publisher's key and the registry manifest, as
   publication requires them. A version with a withdrawn file cannot be
   released. A proxied provider keeps its upstream namespace (for example
   `hashicorp`) and is refused; promote providers from the hosted
   repository that publishes them.
2. **Promotion moves each file to the stage's namespace.** The stage
   records the same bytes at `providers/STAGE/TYPE/VERSION/FILE`. Its
   metadata changes only in the namespace; the key ID and verified
   signature stay. Clients of the stage install `HOST/STAGE/TYPE` and lock
   the digests the publisher signed. The stage's status check, rollback
   check and copied properties use the moved paths.
3. **The manifest keeps the source paths.** A release records what was
   approved at its source. Each stage derives its path from its own name,
   so one release can reach several stages.

## Consequences

- Consumers address each stage's providers by that stage's name. This is
  already true of modules (`HOST/STAGE__NAMESPACE/NAME/SYSTEM`).
- Changing a consumer from the build registry to the stage is a provider
  address change in Terraform's terms (`terraform state replace-provider`),
  as it would be between any two registries.
- Distribution bundles carry the source paths a release recorded. This
  decision and its evidence do not cover distributing provider versions to
  edge registries.
