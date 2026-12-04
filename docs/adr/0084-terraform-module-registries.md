# 0084: Serve hosted Terraform/OpenTofu module registries

Status: accepted. Hosted modules. Local macOS ARM64 evidence with stock
OpenTofu 1.12.6; no Terraform, Linux or CI replay yet. Provider registries are
a separate decision.

## Problem

GOAL requires Terraform/OpenTofu module and provider registries
(FMT.TERRAFORM). Clients find a host's registry through
`/.well-known/terraform.json`, list versions and ask for a download location.
They then fetch the archive with a generic getter that sends no registry
credential: OpenTofu 1.12.6 sent neither its configured token nor `.netrc`
credentials when it fetched the archive.

## Decision

1. **Format and addressing.** Repositories use `format: terraform`. Service
   discovery is public and returns `{"modules.v1":"/terraform/_/modules/"}`.
   A module source is `HOST/REPOSITORY__NAMESPACE/NAME/SYSTEM`. Repository
   names cannot contain `_`, so the split is unambiguous, and `_` can never
   name a repository. Each repository also serves the protocol directly at
   `/terraform/REPOSITORY/v1/modules/`. Only hosted mode exists.
2. **Identity.** Namespaces and names follow the registry rules; systems are
   lowercase alphanumerics. Addresses compare without case and archives are
   stored at `modules/NAMESPACE/NAME/SYSTEM/VERSION.tar.gz` in lowercase.
   Versions are strict SemVer 2 without a leading `v`.
3. **Publication.** `PUT .../v1/modules/NAMESPACE/NAME/SYSTEM/VERSION` takes a
   gzip-compressed tar archive with a writer credential. Bytes are staged and
   synced before inspection, and the reference commits through the shared
   mutation journal. Same bytes are idempotent, different bytes conflict and
   a deleted version cannot be republished until restored.
4. **Bounded, inert inspection.** `internal/tfmodule` reads at most 64 MiB
   (256 MiB expanded, 20,000 members). Only regular files and directories
   with contained, case-distinct names are accepted, and at least one `.tf`
   or `.tf.json` file must sit at the root. Configuration is never parsed or
   evaluated.
5. **Download grants.** `GET .../VERSION/download` resolves the version
   through the shared path. It returns `204` with `X-Terraform-Get` naming
   `/terraform/_grant/GRANT/NAME-VERSION.tar.gz`. The grant expires after
   five minutes and is AES-GCM sealed with a key derived by HKDF from the
   shared pagination key file, so every replica can redeem it and it is never
   interchangeable with a cursor. It is encrypted and bound to the tenant,
   credential digest, repository, path and exact digest. On redemption the
   credential is checked again by every store read, and the version is
   resolved again, so revocation, current denial, lifecycle and grants apply
   even to grants already issued.
6. **Consumption and search.** Version lists, downloads, direct archive reads
   and `v1/modules/search?q=` share the review, denial and lifecycle filters.
   Search returns the newest current version of each matching module.

## Consequences

- A grant URL is a short-lived bearer capability; clients may print it in
  errors. It names no credential and works only while the issuing credential
  and the version remain valid.
- Provider registries are ADR 0085, groups ADR 0100 and proxies ADR 0102;
  replication remains planned.
- Replicas must share one `pagination_key_file`; a replica with a different
  key refuses grants issued elsewhere.
