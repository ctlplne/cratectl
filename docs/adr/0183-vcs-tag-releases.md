# 0183: Releases carry a VCS tag's closure beside the manifest

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL and stock
git 2.54.0. No Linux replay yet. Schema 22 (unaccepted) gains
`release_closure_objects`.

## Problem

A VCS repository (ADR 0152) serves release tags with git's own object
names. A tag is usable only with every object it reaches: its commit, that
commit's trees and blobs, and its whole history. A release manifest holds
at most 1000 entries, which one tag's history can exceed many times. So
ADR 0172 left VCS tags unpromotable. Every release row awaited a way to
carry them.

## Decision

1. **A release names the tag.** A VCS entry is a tag's reference,
   `NAME.git/refs/tags/TAG`. An object named alone is refused.
2. **The server derives the closure.** When the release is recorded, the
   server walks from the tag through every object it reaches, reading each
   stored object as the release's creator under current policy:
   - each object must be stored, consumable, match its git name, and have
     the kind its reference requires;
   - submodule entries name other repositories and are not followed;
   - the walk is bounded like a push: at most 100,000 objects, and 1 GiB
     of stored objects.
3. **The release keeps the closure beside its manifest.** The objects are
   recorded in `release_closure_objects`, one row per object, naming the
   tag's entry. The tag's manifest entry records `closure`: the number of
   objects and the SHA-256 of one `PATH DIGEST` line per object, in path
   order. The manifest digest therefore covers the closure, and an exact
   history no longer depends on SHA-1 alone.
4. **The closure is a reference to stored bytes.** Its rows fence a
   concurrent reclamation as other references do, and reclamation keeps
   their bytes while the release exists.
5. **Promotion checks and copies the closure.**
   - The recorded rows must match the entry's record.
   - The stored bytes of every object are verified before promotion, as
     an OCI image's blobs are.
   - In the promoting transaction, every object must still be stored at
     its digest and consumable under current policy. A denied object
     refuses promotion with `release_denied`.
   - The objects are then recorded at the stage's repository with the tag.
6. **Bundles.** A release bundle carries each tag's closure listing and
   objects, and its importer publishes the tag through the destination's
   receive-pack (ADR 0186). Until then, such a release was refused with
   `release_not_bundled`.

## Consequences

- Stock git clones a promoted tag from the stage with the same tag object,
  commit IDs and history, and `git fsck --strict` passes.
- A push of more than 4,096 new objects had failed at the integrity
  queue's per-call batch, short of ADR 0152's 100,000-object bound. Checks
  are now enqueued in batches, so the bound holds. The release journey
  pushes 4,707 objects.
- Recording a large release reads every object of its tags once, and
  promotion records them all in one transaction.
- VCS tags reach another installation in a v2 release bundle (ADR 0186).
