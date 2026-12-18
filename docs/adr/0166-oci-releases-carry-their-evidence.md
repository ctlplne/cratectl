# 0166: OCI releases carry their evidence

Status: accepted. Local macOS ARM64 evidence with stock curl, stock cosign
3.1.6 and 2.6.6 and real PostgreSQL; no Linux replay yet. No schema
change.

## Problem

Releases (`docs/operator/releases.md`) promoted generic, Maven, PyPI and
npm files, but not container images. An image is a graph: a manifest,
perhaps an index of platform manifests, and blobs. Its signatures and
attestations are separate manifests, linked either as OCI referrers
(ADR 0007) or by cosign 2's `sha256-DIGEST.sig` tags. GOAL section 8 says promoting a release must
preserve its bytes and evidence, and rebinding tags is not proof. If an
image arrives at a stage without its signatures, a signature policy there
refuses it and `cosign verify` fails there.

## Decision

1. **Exact names.** A release entry in a hosted OCI repository names an
   image manifest by tag or digest. A tag resolves to its digest when the
   release is created, and blobs cannot be named alone.
2. **Evidence in the manifest.** When the release is created, each named
   image manifest's evidence joins the release manifest. Evidence means
   the manifest's OCI referrers, up to 64, and the manifests its cosign
   `.sig`, `.att` and `.sbom` tags name. Each joins as an entry with
   `evidence_for` set to the image's path, and `tag` set for a cosign
   tag. The evidence is fixed by the immutable manifest and its digest;
   signatures added later belong to a later release. Evidence that
   current policy withholds is not included.
3. **Whole graphs.** Planning lists every blob and manifest of each
   entry's graph, and the server verifies all their stored bytes.
   Promotion then re-reads each graph under current policy and records
   it at the target, children before parents. Each manifest goes through
   the normal OCI publication checks. Images are recorded before their
   evidence.
4. **Tags.** At the target, the image manifest receives the release
   version as a tag (`+` becomes `_`) and `latest`, and cosign tags are
   recreated. A version or cosign tag that names another manifest there
   is refused, so promotion never silently rebinds a released version or
   drops other signatures. Only `latest` moves, and a rollback moves it
   back. One image manifest per image keeps these tags unambiguous.
5. **Monitoring and gates.** The stage's current release re-reads every
   entry's graph at the target. Losing a manifest, blob or evidence entry
   reports `at_risk`. Evidence gates (assessment and build) apply to
   images, not to their evidence entries.
6. **No signing.** cratectl copies the signatures that customers' tools
   made and signs nothing (GOAL 4.1).

## Consequences

- Releases created before this change keep their manifest digests,
  because the new fields are omitted when empty.
- Release bundles for distribution still carry only manifest entries, so
  an OCI release cannot yet be imported at a destination.
  OCI-aware import remains future work.
- Referrers of evidence, such as a signature on an SBOM, are not followed.
