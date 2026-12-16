# 0147: Edge installations kept in step by edge-sync

Status: accepted. Local macOS ARM64 evidence with the candidate CLI, stock
OpenSSL and stock curl; no Linux replay yet.

## Problem

GOAL section 8 asks for Distribution and edge workflows (DIST.EDGE): an
edge site close to its consumers that receives released content from a
source and stops offering it when the source withdraws it. ADR 0122
provided bundles, import and receipts, but each step was manual.

## Decision

1. **The edge is a cratectl installation.** It holds the released files in
   ordinary hosted repositories under its own governance. Its consumers use
   it like any other cratectl installation.
2. **`cratectl edge-sync`** runs on the edge side with a source client
   (writer, to acknowledge) and an edge client. Each pass:
   - lists the destination's distributions
     (`GET /api/v1/distributions?destination=`);
   - downloads each open bundle into a private state directory. A partial
     file resumes with `Range` and `If-Range`, and the assembled bundle must
     match the source's ETag, which is its SHA-256;
   - imports through the same code as `dist-import`. The customer's
     signature is checked under the trusted key before any file is read;
     then every file's size and SHA-256 is checked, and nothing is published
     until the whole bundle verifies;
   - posts the receipt with a stable idempotency key;
   - when a release it imported is withdrawn at the source, retires those
     files through the edge's lifecycle API, so its clients can no longer
     fetch them. The retirement is journaled at the edge.
3. **State.** Per-release progress lives in `edge-state.json` in the state
   directory. An interrupted pass resumes, and a completed release is not
   repeated.

## Consequences

An edge follows its source with one scheduled command, including
withdrawal, which ADR 0122 left to the destination. Retirement at the edge
does not stop copies its clients already downloaded. Disconnected sites
keep using `dist-import` with media carried across the gap.
