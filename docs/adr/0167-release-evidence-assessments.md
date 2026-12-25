# 0167: Release evidence carries assessments and attestations

Status: accepted. Local macOS ARM64 evidence with stock curl, OpenSSL,
osv-scanner and syft and real PostgreSQL; no Linux replay yet. Migration
22, not yet accepted, gains two partial expression indexes on the journal.

## Problem

A release evidence bundle held the release, its builds and the journal
events that recorded the release. GOAL section 8 asks for evidence that
covers the artifacts' security record and their signatures and
attestations, and for verification by ordinary tools. Release events were
also found by reading the whole journal, which grows without bound.

## Decision

1. **Assessments.** For each manifest artifact that is not itself
   evidence, the bundle records:
   - the artifact's current content decision;
   - its scan under the repository's vulnerability policy, if the scan is
     of the same bytes;
   - its SBOMs (format, spec version, document SHA-256, component count);
   - its VEX document (SHA-256, statement count).

   Document bytes stay in cratectl; their digests let a holder of the
   documents check them.
2. **Attestations.** Each evidence entry of the manifest (ADR 0166) is
   described with its kind: `oci-referrer`, `cosign-tag` or
   `helm-provenance`. An OCI referrer also gets its artifact type and its
   Sigstore predicate-type annotation. The bytes are the manifest
   entries, so the release's manifest digest covers them.
3. **Journaled proof.** For each assessment, the bundle carries the
   latest journal event that recorded each included item:
   - `artifact.scanned` with the same feed, snapshot, scanner and status;
   - `artifact.sbom.attached` with the same document digest;
   - `artifact.vex.attached`, which now records the document's SHA-256.

   `cratectl release-verify` accepts an assessment event only if it
   names a manifest artifact's exact digest. It refuses an assessment
   that no included event recorded, and an attestation that is not an
   evidence entry. A scan's decision is reported as evaluated at export,
   because re-evaluation (ADR 0164) changes it without a new scan.
4. **Indexed selection.** `events_release_selection` indexes release
   events by name and version. `events_assessment_selection` indexes
   assessment events by repository and path. Both are partial expression
   indexes on the payload's kind. The export queries use exactly those
   expressions. A store test checks that, with sequential scans disabled,
   both queries plan as scans of those indexes.
5. **Bounds.** A bundle holds at most 1,000 events and 48 MiB, below the
   64 MiB that `release-verify` reads. Each artifact's event search reads
   at most 64 events. (Changed on 2026-12-25: 64 later scans of a path hid
   the event that had recorded its SBOM, and the bundle was refused. The
   search now looks for each item by what the event recorded, without that
   bound. A bundle carries the newest 256 builds and counts the others in
   `builds_omitted`. It holds 5,000 events, so that the largest release fits
   with a scan, two SBOMs and a VEX document of every file.)

## Consequences

- VEX documents attached before this change have no journaled digest.
  An export that includes one fails verification until the document is
  attached again.
- Scan findings travel in full, so a release of many heavily vulnerable
  artifacts can reach the size bound and must be split.
