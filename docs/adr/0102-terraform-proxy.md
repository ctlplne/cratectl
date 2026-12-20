# 0102: Proxy remote Terraform/OpenTofu registries by verified version

Status: accepted. Local macOS ARM64 evidence with stock OpenTofu 1.12.6;
HashiCorp Terraform, Linux and CI replay pending.

## Problem

GOAL requires Terraform proxies (FMT.TERRAFORM.PROXY). A remote registry
answers service discovery, module version lists and download locations, and
provider version lists and per-platform download descriptions. A module
location is a go-getter address, often a VCS URL on another host. A provider
description carries the zip, `SHA256SUMS` and signature URLs and the
publisher keys, which the client trusts as served. A proxy must serve only
bytes that pass the rules a hosted repository applies to a publication, keep
serving them when the remote is down, never let the remote change them, and
apply current policy to every answer. GOAL 4.1 keeps signature verification
in scope and signing out of it.

## Decision

1. **Endpoint and addressing.** A repository with `format: terraform` and
   `mode: proxy` answers at the hosted addresses (ADRs 0084 and 0085).
   Module sources are `HOST/PROXY__NAMESPACE/NAME/SYSTEM` for the remote's
   `NAMESPACE/NAME/SYSTEM`. The proxy's name is its provider namespace, so
   `HOST/PROXY/TYPE` is the remote's `PROXY/TYPE`. One proxy serves one remote
   provider namespace. Toward the remote it sends the configured upstream
   credential, or nothing.
2. **Discovery and catalogs.** The remote's `/.well-known/terraform.json` and
   its version lists are fetched through the shared fenced retrieval lease
   and cache policy, and kept as catalogs under `terraform-catalog/`. A
   discovered API base must resolve inside the configured upstream URL. A
   version list keeps at most the native version limit of strict SemVer
   versions, once each. A provider version also needs valid protocols and
   platforms; malformed entries are dropped.
3. **Module fill.** A download request for a listed version asks the remote
   for its location. The location may be the `X-Terraform-Get` header or a
   JSON `location`. It must be a plain URL inside the configured upstream,
   with no forced getter, subdirectory or query, ending in `.tar.gz` or
   `.tgz`. Any other location fails with
   `upstream_terraform_location_unsupported`. The archive is inspected with
   the publication rules and cached at the hosted path.
4. **Provider fill.** A download request for one listed platform fills the
   version as a publisher uploads it, in this order:
   - `SHA256SUMS` first. Its signature must verify, in `internal/crypto`,
     with a key the remote's description serves. It must list the
     description's zip at the described digest.
   - The signature, and then the key that verified it. Each must verify the
     cached `SHA256SUMS` with the same primary key.
   - The zip, at the digest the cached `SHA256SUMS` lists. It is inspected
     as on publication.

   The completing transaction checks the key ID and digest against the
   cached `SHA256SUMS` again. No protocol manifest is stored: protocols come
   from the remote's version list. cratectl never signs. Clients verify the
   signature again with the key the proxy serves.
5. **Immutable versions.** A cached archive or provider file is never fetched
   again. A refresh keeps the cached bytes, so a remote that later serves
   other bytes can neither replace nor withdraw them.
6. **Listings.** Versions come newest first from the remote's list. A version
   is withdrawn when:
   - its cached archive is denied or deleted;
   - for a provider, its `SHA256SUMS`, signature or key is denied or
     deleted;
   - its fill failed within the retry window;
   - its fill failed verification and nothing was ever cached. Clients do
     not fall back to an older version by themselves, so such a version
     stays withdrawn until a later fill succeeds.

   A platform is withdrawn the same way, by its zip. Under required review
   only cached versions whose files are all allowed are listed. A direct
   download request still fills an unlisted version, so it can be assessed
   or retried; denial and deletion refuse it.
7. **Serving.** Download descriptions, grants, direct reads and search work
   as in a hosted repository, over the cached files and current policy.
   Search lists cached modules only.
8. **Offline service.** Catalogs are served within the configured fresh and
   stale windows when the remote fails. Cached version files are always
   served. An uncached version is unavailable.
9. **Read-only.** Publication answers `405`. A proxy may be a group member;
   a group consults it only for what no hosted member holds (ADR 0100).

## Consequences

- Public registries whose module locations are object-store or other
  go-getter addresses on other hosts cannot be proxied. Git locations on
  hosts with GitHub's archive layout are cached as archives (ADR 0210).
  Registries whose provider downloads live on another host need a
  configured upstream that covers them.
- One proxy per remote provider namespace; a namespace that is not a valid
  repository name cannot be proxied.
- A version yanked by the remote after it was cached stays available until
  an operator denies or deletes it.
- A proxy also serves its providers as a provider network mirror (ADR 0193).
