# 0231 Keep Go versions intact through retirement, export and collection

Accepted for local implementation. Linux replay is pending.

## Decision

A hosted module version has three paths. One withdrawal hides the version,
but restoration remains possible until purge. Applying the path-based
purge from ADR 0156 to just the ZIP closed that option permanently.

Manual and scheduled purges now group the canonical escaped paths before
applying the target limit. A version qualifies only when every member is
retired, old enough, free of active holds and unpurged. The query returns
three skip counts and at most 334 prefixes. The second query checks at most
999 paths against their lifecycle digests and the original publication
metadata. Selection is deterministic by prefix and extension. The existing
plan digest, write fence, transaction, journal and replay rules still apply.
A version already split by an earlier purge requires operator review.

An administrator can explicitly collect a withdrawn, locally published
version while the original bytes remain. ADR 0050 still governs staging
and commit. The historical read exempts each exact representation from
normal discovery visibility while retaining source, review and denial
checks. A replica withdrawal can reflect an upstream denial. Replication
routes and unresolved conflicts therefore preclude this operation.

The manifest profile is `cratectl.go.hosted.retired.export.v1`. Its creation
event is `go.export.retired.created`. The session's immutable event identifies
the requested mode without migrating existing session rows or changing
the ordinary request fingerprint. A later lifecycle revision, including
restore and re-retirement, stops reads, renewal and acknowledgment. A purge
stops serving even if another reference keeps the bytes. The CLI requires
explicit historical collection and offline verification. Destination import
and dependency selection refuse the historical profile.

## Storage consequences

Inventory already released package pins on committed cancellation or expiry.
CAS reclamation counted the historical item rows forever. Both preview and
the final reference check now exclude an item only when its exact tenant
and parent session have committed a terminal state. This applies to single
exports and sets. Acknowledgment, wall-clock expiry alone and failed expiry
attempts retain pins. Manifests, requirement evidence, other live references,
other sessions, the minimum object age and the reclamation fence still apply.

The [operator procedure](../go-module-offline.md#export-a-retired-version-before-purge)
covers the distinction between online visibility and offline use.
