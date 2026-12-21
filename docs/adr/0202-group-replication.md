# 0202: Replicate what a Pub, Ansible, Swift, Conan or RubyGems group serves

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
dart, stock ansible-galaxy and stock SwiftPM; no native Linux replay yet.

## Problem

ADR 0109 replicates hosted repositories and ADR 0197 the files a
catalog-bound proxy cached. The Pub, Ansible and Swift group capabilities
ask for replication too. An edge site that consumes a group wants exactly
the packages the group serves, with the bytes the group serves. Copying each
member separately does not give it that: a group's members may hold the same
package name with different bytes, and the group serves each name from one
owner only (ADRs 0094, 0096 and 0103), so the edge would have to reproduce
the group's ownership rules.

## Decision

1. **Feed.** A Pub, Ansible or Swift group serves the replication feed of
   ADR 0109. It lists its hosted members' release archives at their hosted
   paths, in path order: Pub archives at
   `packages/NAME/versions/VERSION.tar.gz`, Ansible collections at
   `collections/NAMESPACE-NAME-VERSION.tar.gz` and Swift releases, whose
   signatures their metadata carries, at `packages/SCOPE/NAME/VERSION.zip`.
   RubyGems groups (added later) list gems at `gems/FULL-NAME.gem`; since a
   file name does not settle its gem name, each archive's owner is the
   owner of the name its own spec declares among those the file name can
   spell, as the group's download decides (ADR 0098).
   Each archive is listed only from the member that owns its package by the
   group's own rule: the explicit namespace owner, or else the first hosted
   member retaining any release of it. An archive a member holds of a
   package another member owns is never listed, so a replica receives the
   bytes the group serves and no others.
2. **Policy.** An owner's entry is withdrawn when it is deleted, denied, or
   unreviewed while the group or the owner requires review, as a hosted
   feed withdraws. The feed is read under the caller's own grants on the
   group and its members.
3. **Content.** `replication/content?path=` reads the archive from its
   current owner under current group and member review, bound to the group's
   revision as the group's own download is, and re-checked before the bytes
   leave. It fails rather than falling through to another member.
4. **Replica.** The replica is an ordinary hosted replica of the format,
   which checks each archive by the hosted rules and applies its own
   signature policy. A replica of a group is pull-only, since push
   replication requires a hosted source.
5. **Bounds.** The feed reads each hosted member's next rows by its own path
   index and merges them, a batch larger than the number of members, so a
   page always ends past a whole path and resumes from the last path it
   listed. Ownership is cached per batch so that skipped paths cannot
   grow the cache indefinitely.
6. **Conan.** The hosted owner of the recipe name (ADR 0099) supplies
   every file under `conan/`. A page can cut across a revision. Within
   the same database snapshot, look up the requested files and the
   possible recipe and binary siblings for each owner's entries. This
   costs at most eight distinct paths per entry and one dependency query
   per selected owner. Apply the same manifest and parent recipe checks
   as native downloads. Only complete revisions carry metadata. An
   incomplete revision contributes withdrawals without digests or file
   metadata. Content fetches repeat the checks under current policy.

## Consequences

Edge sites receive a group's effective view: stock dart, ansible-galaxy and
SwiftPM resolve from a replica of a group with the owners' bytes. A proxy
member's cache is not part of its group's feed; replicate the proxy itself
(ADR 0197) for what it cached. A change of ownership, such as a new
namespace owner, changes which member's archive the feed names at a path;
a replica records a path that now names other bytes as a conflict rather
than overwriting it (ADR 0109).
