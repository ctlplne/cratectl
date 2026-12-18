# 0090: Serve hosted Ansible collection repositories

Status: accepted. Hosted collections through the Galaxy v3 API subset that
stock `ansible-galaxy` uses. Local macOS ARM64 evidence with stock
ansible-core 2.22.1; Linux and CI replay pending. Collection signatures are
served (Signatures, below), and hosted roles through Galaxy's v1 role API
(Roles, below). Deprecation and search beyond namespace filtering are not
implemented; proxies are ADR 0095, groups ADR 0096 and replication ADR
0109.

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
- Deprecation remains.

## Roles

`ansible-galaxy role install` reads Galaxy's v1 role API: it looks a role up
by `owner__username` and `name`, lists its versions, and downloads the chosen
version from that version's `download_url` without sending its token.

1. **Publication.** A writer uploads a role archive with
   `PUT roles/NAMESPACE/NAME/VERSION.tar.gz`. Galaxy publishes roles by
   importing GitHub repositories; cratectl does not fetch them. The
   namespace follows the collection namespace rule, the name is lowercase
   letters, digits, `_` and `-`, and the version is SemVer.
2. **Inspection.** The archive is staged and synced, then read without
   extraction within the collection limits: a gzip tar of regular files,
   directories and relative symbolic links that stay inside the role, with
   clean, distinct names and a regular `meta/main.yml` (or `main.yaml`) at
   its root or under a single top-level directory, as GitHub archives are.
   Anything else is refused (400) and never committed. A version never
   changes: identical bytes are accepted again, different bytes conflict
   (409).
3. **Discovery.** The repository root advertises `v1` beside `v3`.
   `v1/roles/?owner__username=NS&name=NAME` answers the role when it has a
   consumable version, and `v1/roles/NS.NAME/versions/` lists those versions
   with no next page. Denied, deleted, retired and, under review,
   unapproved versions are omitted. Responses name no GitHub repository, so
   the client cannot fall back to GitHub.
4. **Download grants.** Each `download_url` is a grant sealed with the shared
   pagination key for the caller's identity and credential, the repository,
   the path and the digest, valid for ten minutes, at
   `/ansible/_grant/GRANT/NS.NAME-VERSION.tar.gz`. Redemption reads the
   archive again as that identity, so revocation, denial, deletion and
   grants apply then, and the digest must still match. A tampered or expired
   grant is 404.
5. **Lifecycle and retention.** Roles use the decision and lifecycle APIs at
   their paths, and retention ranks a role's versions apart from a
   collection's of the same name. Replicas copy roles with collections.

Roles are served by hosted repositories and their replicas. Groups and
proxies do not serve roles; their discovery advertises only `v3`.

## Signatures

A customer signs a collection version with its own key; cratectl never
signs.

1. **Key.** An administrator publishes the repository's armored OpenPGP
   public key at `cratectl/signing-key.asc` (PUT); readers can download it
   there.
2. **Signatures.** An administrator publishes a detached, armored signature
   of a version's `MANIFEST.json` at
   `cratectl/signatures/NAMESPACE-NAME-VERSION.tar.gz.asc` (PUT). cratectl
   reads the exact `MANIFEST.json` bytes from the version's current archive
   (inspected as at publication) and keeps the signature only when it
   verifies with the published key (RSA or Ed25519 with SHA-2), binding it
   to that archive's SHA-256 and the key ID. Before a key is published a
   signature answers 409; one over other bytes or by another key, 422.
   Writers cannot publish either. Both may be replaced, as keys rotate.
3. **Serving.** A version's Galaxy detail lists its signature in
   `signatures`, as `ansible-galaxy` reads it, only while the signature is
   consumable under the repository's policy and still bound to the
   version's archive and the current key. Clients verify it themselves with
   `--keyring` and `--required-valid-signature-count`. Denying or deleting
   the signature withdraws it. Replicas keep the binding.
