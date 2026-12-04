# 0090: Serve hosted Ansible collection repositories

Status: accepted. Hosted collections through the Galaxy v3 API subset that
stock `ansible-galaxy` uses. Local macOS ARM64 evidence with stock
ansible-core 2.22.1; Linux and CI replay pending. Roles, proxies, groups,
signatures, deprecation, search beyond namespace filtering and replication
are not implemented yet.

## Problem

FMT.ANSIBLE requires repositories that `ansible-galaxy collection publish`,
`install` and `download` use unchanged.

A collection artifact is a gzip tar that `ansible-galaxy collection build`
writes:
- `MANIFEST.json` holds the namespace, name, version and dependencies, and
  the SHA-256 of `FILES.json`;
- `FILES.json` lists every other member with its type and, for a file, its
  SHA-256. A symlink is listed as a file with its target's hash.

Collections hold modules and plugins that run on the client. cratectl must
never run them.

## Decision

1. **Endpoint.** A hosted repository with `format: ansible` is served at
   `/ansible/REPOSITORY/`. Clients name that URL as a Galaxy server. Discovery
   answers `{"available_versions": {"v3": "v3/"}}`.
2. **Authentication.** The client sends `Authorization: Token TOKEN`.
   cratectl accepts the tenant token in that form and mints nothing.
   Anonymous requests get 401.
3. **Publish.** `POST v3/artifacts/collections/` takes the client's
   multipart form. The file part is staged and synced, bounded to 128 MiB,
   and must match the `sha256` field (400 if not). It is then inspected:
   - members must be regular files, directories or contained relative
     symlinks, with distinct clean names, at most 20,000 of them and 512 MiB
     expanded; hard links and devices are refused;
   - `FILES.json` must hash to the manifest's checksum, list every member and
     give each file its SHA-256 (a symlink's target for a symlink);
   - the namespace and name must be Galaxy names, the version strict
     semantic version, and at most 100 dependencies of the form `ns.name`.

   A failed inspection gets 422. The artifact commits through the mutation
   journal at `collections/NS-NAME-VERSION.tar.gz`. A version never changes:
   identical bytes are accepted again and different bytes conflict (409).
4. **Import tasks.** Galaxy publishes asynchronously; cratectl imports
   synchronously. The answer is 202 with a task URL naming the version, and
   the task reports completed once that version is stored, or failed.
5. **Reads.** Collection, version list and version detail responses come
   from one listing of consumable versions: denied, deleted and unapproved
   bytes are omitted. Versions are sorted by semantic version, newest first.
   Version detail gives the stored digest and dependencies, so the client
   verifies the bytes it downloads. Downloads use the shared read path.
6. **Client caches.** The client caches responses and refreshes them when a
   collection's `updated_at` changes. cratectl's value names the newest
   commit time and the consumable versions, so a withdrawal refreshes it.
7. **Removal.** There is no delete endpoint. Versions are withdrawn with the
   decision and lifecycle APIs, which keep audit, holds and retention.

## Consequences

- Denying or deleting a version removes it from resolution; the client
  falls back to another version that satisfies the requirement, or fails.
  Restoring it lists it again.
- One collection's versions are read within the native version limit.
  Larger listings fail rather than truncate. Listings are single pages.
- Roles, proxies of Galaxy or Automation Hub, groups, collection signatures,
  deprecation and replication remain.
