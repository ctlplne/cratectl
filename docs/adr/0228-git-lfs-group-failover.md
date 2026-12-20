# 0228: Git LFS groups fail over between remotes

Status: accepted. Local macOS ARM64 evidence with stock git and git-lfs;
Linux replay pending.

## Problem

A Git LFS group asks its members in order for an object, and a lower member
answered only after a confirmed `404` at every member before it (ADR 0108).
A proxy member whose remote was down or delivered bytes that did not hash to
the object ID stopped the lookup, so one unreachable host failed every
download through the group, even when a later member's remote held the
object. Teams that list the same assets on several Git hosts could not rely
on a group to keep working when one host failed.

## Decision

1. **An object ID names exact bytes.** In a group whose settings set
   `git_lfs_failover`, a proxy member whose remote fails during a download
   (the retrieval fails, or the bytes do not hash to the object ID) is named
   unavailable for that download, and selection passes over it to the next
   member. The next member's copy is verified against
   the same SHA-256 object ID, so it is the same object. This amends ADR
   0108, under which only a confirmed `404` permitted fallback, for groups
   that opt in. Without the setting a group keeps ADR 0108's rule, so an
   unavailable remote stops lookup and a group that orders a remote first
   to follow its deletions keeps doing so. The setting is refused on any
   other repository.
2. **Nothing a member would withhold is released.** A member is passed over
   only when it would serve any verified object on arrival: it is a proxy
   without a copy of the object, requires no review, has no signature or
   vulnerability policy, and has no decision other than allowed for the
   object's bytes. Otherwise the remote's failure is the answer. A member
   holding a copy is selected as before, so its denial, review or deletion
   still stops lookup, and a `namespace_owners` rule still binds an object
   to one member without fallback.
3. **Failures stay visible.** When no later member holds the object, the
   first remote's failure (`502`) is the answer, not `404`. The final check
   before bytes are served repeats selection with the same unavailable
   members; if one may no longer be passed over, the download is refused as
   a changed source (`503`).
4. **Order still decides.** Failover applies only within the download that
   saw the failure. With every remote up, the first member holding or able
   to fetch the object serves it, and batch responses and searches never
   contact a remote.

## Consequences

- A group of proxies of independent Git hosts, with `git_lfs_failover`,
  keeps serving while one host is down, from whichever later member's
  remote holds the objects. A remote's deletion of an object is not seen
  while that remote is down, so a group that must follow a remote's
  deletions leaves the setting off.
- Each download through an unavailable member pays for its failed retrieval
  until the failure cache expires.
- Review, signature and vulnerability policy on an earlier member keep the
  group from failing over past it; to fail over past such a member, apply
  that policy to the group or its other members instead.
