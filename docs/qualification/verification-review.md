# Verification review

A capability row moves from implementing to verified only through this
review, against a whole qualification campaign that the exact-source
verifier accepted at one candidate. CI results alone never verify a row,
and neither does an implementation label (GOAL.md section 3).

## Criteria

A reviewer marks a row verified at the campaign candidate only when the row
records, with references, that:

1. **Behaviour is complete.** Every requirement the row's own limits name
   as remaining has later evidence that satisfies it, cited by commit or
   evidence path. A statement about where a run happened (a host, an
   operating system, an architecture) is not a requirement when item 3
   covers the required platforms.
2. **The acceptance journey is whole.** Stock clients, named with their
   versions, publish and consume exact bytes where the row moves bytes; the
   journeys exercise permission and tenant isolation, a policy denial, and
   a failure or recovery. Where a case cannot apply to the row, the review
   names it and says why. Failure and recovery may be shown by the
   format-independent journeys of the machinery the row uses, cited by
   name; so may permission, tenant and policy cases, when the row adds no
   authorization of its own to that shared machinery (for example a format
   found through the shared tenant search, whose grant, decision and tenant
   filtering is one query for every format).
3. **The campaign ran it.** Every test behind the row's evidence passed in
   the accepted campaign, on Linux amd64 and arm64, plainly and under the
   race detector, except journeys that the candidate's own workflow
   declares not native to arm64, which ran on amd64. A check of the
   stock-client conformance suite drives the campaign's production binary
   as a separate process, as an operator runs it, so it never runs under
   the race detector. It counts when it passed on both architectures and
   Go journeys that exercise the same server paths for the row ran plainly
   and under the race detector. Every evidence candidate is an ancestor of
   the campaign candidate.
   A journey through a public registry may run up to three times within one
   test. It is repeated only if cratectl recorded a temporary failure of that
   registry during the failed attempt (`transient_upstream_failure`), or a
   direct read of it kept failing. Any other failure, a data race or a panic
   fails at once. The log shows each repeat as `REPEATED`, and a review that
   cites the journey says so. Jobs and workflows still count at their first
   attempt only.
4. **No open defect affects the row.**
5. **The record is updated.** The row's candidate becomes the campaign
   candidate, its evidence gains the accepted campaign record, its limits
   gain a sentence that starts "Verified at" and cites items 1 to 4, and
   its next action names what would extend the row. Its stock client
   versions are filled in.

A row that falls short keeps its state, and its next action names exactly
what is missing. A verified row stays verified at its candidate; later
changes to its code or journeys are verified again by the next accepted
campaign. Each decision, either way, is logged in
`verification-review.json` with its reasons.
