# 0085: Serve publisher-signed Terraform/OpenTofu provider registries

Status: accepted. Hosted providers. Local macOS ARM64 evidence with stock
OpenTofu 1.12.6; no Terraform, Linux or CI replay yet. Extends ADR 0084.

## Problem

FMT.TERRAFORM also requires provider registries (`providers.v1`). A provider
version is a set of files rather than one archive:
- one zip per platform;
- a `SHA256SUMS` file listing them;
- the publisher's detached OpenPGP signature over that file;
- a protocol manifest;
- the publisher's public key.

Clients install a version only if the signature verifies with a key the
registry returns.

GOAL 4.1 excludes signing services from cratectl. Artifact verification and
external signing stay in scope.

## Decision

1. **Addressing.** Provider namespaces may contain only letters, digits and
   single dashes, so the module form `REPOSITORY__NAMESPACE` cannot be used.
   A repository's name is therefore its provider namespace, and providers are
   addressed as `HOST/REPOSITORY/TYPE`. Service discovery adds
   `providers.v1` at `/terraform/_/providers/`, and each repository also serves
   `/terraform/REPOSITORY/v1/providers/REPOSITORY/TYPE/`. Repositories whose
   names are not valid provider namespaces cannot be addressed this way.
2. **Publication.** `PUT .../v1/providers/REPOSITORY/TYPE/VERSION` takes an
   uncompressed tar of exactly the release files, named as in a HashiCorp
   release, plus `signing-key.asc`.
   - Each member is staged and synced separately.
   - `SHA256SUMS` must list every platform zip with its exact digest, and the
     manifest if it is listed.
   - It may list no other files.
   - The manifest must declare protocol versions.
   - Every zip is inspected without extracting it: a bounded set of regular
     files with contained, distinct names, including the
     `terraform-provider-TYPE` executable.
   - All files then commit in one journal transaction, so a version never
     changes: identical files are idempotent and any changed file conflicts.
3. **Verification, not signing.** `internal/crypto` verifies the detached
   signature over `SHA256SUMS` against the bundled key before anything
   commits.
   - It accepts RSA and Ed25519 primary keys, or a signing subkey with a valid
     binding signature.
   - Digests must be SHA-2; binary-document signatures only.
   - The primary key ID is recorded with every file.

   cratectl never signs. Clients verify again with the key the registry
   serves, including identities, expiry and revocation. An OpenPGP signing
   fixture exists only in integration-tagged test code.
4. **Consumption.** Each file is an artifact under
   `providers/REPOSITORY/TYPE/VERSION/FILE` and goes through the shared review,
   denial and lifecycle filters. A version is listed only while its sums,
   signature, key, manifest and at least one zip are all current for the
   caller. A platform is listed only while its zip is.

   The download response carries the key and three five-minute grants, for
   the zip, `SHA256SUMS` and the signature. They are sealed like module grants
   (ADR 0084) and re-authorized on redemption.

## Consequences

- Under required review, every file of a version must be allowed before the
  version is offered.
- One namespace per repository. Several publishers' providers need several
  repositories.
- Groups are ADR 0100 and proxies ADR 0102. Mirrors (`providers.v1`
  network mirror protocol), replication and HashiCorp Terraform evidence
  remain.
