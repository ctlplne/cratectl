# 0108 Ordered Git LFS downloads

## Decision

Use the existing Git LFS batch endpoint and transfer grants for read-only
groups of 1–32 hosted or proxy repositories. A client supplies an object
ID and size. The same object can have different policy and lifecycle states
in two repositories even though its bytes are identical.

For each object, read the group revision, all member grants and the
applicable artifact decisions in a repeatable-read transaction. Select the
first member holding that object, or only the member named by an exact
`OID/` ownership rule. Group and member review requirements both apply.
Each member gets a separate bounded artifact read. A refusal stops lookup.

If a proxy has no retained copy and no current absence proof, defer its
lookup to grant redemption. No network operation runs in the transaction.
After each fill, start selection again with current policy. At most one
fill per member is allowed for a transfer. A zero-lifetime negative can
authorize fallback for that request only while its generation still matches.
Verified, retained copies keep their content identity through outages.
With a zero positive cache lifetime, concurrent readers share the same
verified immutable generation. The database still checks policy on every
read and a source edit or explicit cache invalidation fences that binding.

Previous proxy versions recorded both upstream `404` and `410` as `404`.
Bind new LFS negatives to their path and generation using the retrieval's
validation fields and preserve the remote status. Refresh ambiguous older
negatives before considering a lower member. Only a confirmed `404` permits
fallback. No schema change is required.

Seal the endpoint revision into each transfer grant and authenticate the
original reader on redemption. After verifying stored bytes, repeat the
selection and require the same physical member, source revision, digest
and size before sending headers. This catches a higher-priority copy added
during hashing. Clients retry with a fresh batch if the source changed.

Group artifact pages and individual reference inspection share this
selection inside a single read transaction. Check all member permissions
before listing paths or exposing cursors. When the proxy would have to
fetch or refresh, omit the object without contacting the remote. A page
examines at most 1,000 paths divided by the member count, bounding work
even if each object needs a complete traversal.

## Limits

An uncached object may require contacting successive remote servers during
transfer. A changed decision after admission affects subsequent requests.
This decision covers the basic SHA-256 transfer adapter. File locking,
replication, SSH and independent public Git host qualification remain open.
