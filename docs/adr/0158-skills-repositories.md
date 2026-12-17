# 0158: Skills repositories with a ClawHub-compatible registry API

Status: accepted. Local macOS ARM64 evidence with stock clawhub 0.28.0; no
Linux replay yet.

## Problem

GOAL section 6 requires the current documented agent-plugin and AI-editor
package formats. They must be distributed and governed without silently
executing their contents. JFrog documents Skills repositories (local only).
Each version is a ZIP stored at `SLUG/VERSION/SLUG-VERSION.zip`. Metadata
comes from the frontmatter of the `SKILL.md` inside it, and the protocol is
compatible with ClawHub.

ClawHub's own CLI (`clawhub`, MIT licensed) is the open stock client. It
targets any registry named with `--registry` or `CLAWHUB_REGISTRY`. It keeps
the registry's path when it joins API routes, so each cratectl repository
can be a registry of its own.

## Decision

1. **Endpoint.** `/skills/REPO` serves the ClawHub API that the client
   uses:
   - `api/v1/whoami`, `api/v1/search`, and `api/v1/skills` (list);
   - `api/v1/skills/SLUG`, its `versions`, and `versions/VERSION`;
   - `api/v1/resolve` and `api/v1/download`;
   - `api/v1/skills/-/upload-url`, the upload URL it issues, and
     `POST api/v1/skills` (publication);
   - `DELETE` and `undelete` of a skill or of one version.

   Errors are plain text, as ClawHub's are. A missing skill reads
   "Skill not found", which the client recognizes.
2. **Publication stages every file, then commits one ZIP.**
   - `upload-url` seals a ticket naming the caller's credential, the
     repository, and the file's path, size and SHA-256.
   - The upload stores the bytes only if they match. It answers a sealed
     storage ID that publication redeems.
   - Publication assembles one deterministic ZIP: byte-ordered paths, a
     fixed time and deflate, so equal files make equal bytes. Every file is
     checked again as it is copied.
   - The ZIP is stored in content-addressed storage and committed through
     the mutation journal.
   - Limits: 1 to 1000 files, 20 MiB per file, 50 MiB in all, and exactly
     one root `SKILL.md` of at most 5 MiB.
   - `SKILL.md` frontmatter is decoded as YAML data. Alias bombs are
     refused. Nothing in a skill is executed.
3. **Versions are immutable and owned.**
   - The first publisher of a slug owns it. Other writers cannot publish
     its versions; an administrator can, and the owner stays.
   - A published version never changes. Identical files make the same ZIP,
     so republishing them is accepted.
4. **Latest follows publication.**
   - Each version records its publication time; replicas keep the
     source's.
   - Each tag names the most recent consumable version published with it.
     A version published without tags carries `latest`.
   - Deleted, denied and unreviewed versions are never listed or served,
     so `latest` falls back past them.
5. **Updates match by fingerprint.** The client recognizes an installed
   version by ClawHub's fingerprint: the SHA-256 of `path:sha256` lines,
   ordered as JavaScript's `localeCompare` orders them. cratectl computes
   it with CLDR root collation and stores it with each version. Tests pin
   it to values computed under Node.js.
6. **Lifecycle.**
   - `clawhub delete` and `undelete` map onto lifecycle delete and
     restore, for one version or every version. Each change is bound to the
     digest and revision read in the same request.
   - A restore first verifies the retained bytes.
   - Only the owner or an administrator may delete or restore.
   - Retention treats each version as one unit per slug.
7. **Groups** serve each slug from the member that owns it: the first
   hosted member retaining any version, deleted or denied ones included,
   so a lower member never substitutes different bytes. A group may also list proxy members. In
   member order, they answer only for slugs that no hosted member holds, so
   a remote never shadows a private skill, whatever the member order. A
   proxy member's local denials apply through the group. A namespace owner
   (`SLUG/`) confines a slug to its member: a slug pinned to a hosted member
   never falls through to a proxy, and the proxy's copy is not listed.
   Groups are read-only.
8. **Replication.** Replicas recompute each version's files, fingerprint
   and `SKILL.md` metadata from the ZIP. Display name, changelog, tags,
   owner and publication time come from the source.
9. **Proxies of a remote ClawHub registry.**
   - The proxy admits one catalog per slug at `skills-catalog/SLUG`: the
     remote skill's display name, owner and tags, and its versions, read
     page by page.
   - A version's ZIP is fetched from `api/v1/download?slug=...&version=...`.
     It goes through the upstream transport's bounded query, which admits
     only the `slug`, `version` and `cursor` keys. A redirect, for example
     to signed object storage, is followed at most five times and only to
     a configured download source: the most specific by path, with its own
     credential and no other, and with a query only if that source allows
     signed queries.
   - The ZIP is inspected like a published one. Where the remote states
     the version's fingerprint or file digests, the ZIP must match them.
     clawhub.ai adds its own `_meta.json` (owner, slug, version, publication
     time) to every download, and does not list it. The proxy accepts that
     one file only when it is small JSON naming the requested slug and
     version. The fingerprint and file count cover the published files
     without it.
   - Once cached, a ZIP never changes.
   - Versions withdrawn by a local denial or deletion, or by a failed or
     empty fill within the retry window, are not offered. Under review, or
     while the catalog is served stale, only cached and consumable versions
     are offered.
   - Search and browsing cover the catalogs the proxy already holds.

## Consequences

- Stock clawhub works against cratectl unchanged: login, publish, install,
  update, search, inspect, delete and undelete.
- cratectl does not serve ClawHub features that have no repository
  meaning: stars, moderation reports, publisher organizations, the
  skills.sh catalog, GitHub-backed installs, scans, and owner migration
  (refused).
- Install telemetry is not accepted; the client treats it as best effort.
- A remote that redirects archive downloads needs its storage host as a
  download source, with `allow_signed_query` for signed URLs.
