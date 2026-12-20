# 0122: Distribute releases to remote and disconnected destinations

Status: accepted. Local macOS ARM64 evidence with stock curl and OpenSSL and
the candidate CLI; no Linux replay yet.

## Problem

GOAL section 8 requires controlled distribution to remote and disconnected
sites with signed manifests, resumable transfer, integrity verification,
destination acknowledgments, bandwidth limits, staged rollout and clear
withdrawal semantics (DIST.*).

## Decision

1. **Bundle.** A release bundle is a deterministic tar of `bundle.json` (the
   release's name, version, manifest digest and files), the customer's DSSE
   signature over `bundle.json` when attached, and each distinct file under
   `files/SHA256`. A release with a VCS tag also carries the tag's closure
   (ADR 0186). Identical inputs give identical bytes, so the bundle's
   SHA-256 is a stable ETag.
2. **Signing.** cratectl never signs. Customers fetch `bundle-document`, sign
   it with their own tooling and attach the envelope; it must cover exactly
   the current document. A document is at most 4 MiB, which a release's 1000
   files with long paths fit, and an envelope, which carries the document in
   base64, at most 6 MiB. Until DEFECT.0206 an envelope was limited to
   64 KiB, so no release of more than about 250 files could be signed or
   imported.
3. **Transfer.** `GET .../bundle?destination=D` serves a bundle only for an
   open distribution, with HTTP Range and If-Range, so interrupted downloads
   resume with stock tools, at most `--bundle-bytes-per-second`.
4. **Import.** `cratectl dist-import` verifies the signature under
   independently trusted keys before reading any file, checks every file's
   size and SHA-256, publishes only after the whole bundle verifies, and
   writes a receipt.
5. **Acknowledgment.** The source accepts a receipt only when it names
   exactly the release, destination, manifest digest and every file. A
   receipt proves receipt or publication at the destination; it does not
   prove that an earlier copy stopped running.
6. **Rollout.** Distributions carry a wave; a wave opens only after every
   destination of earlier waves has acknowledged.
7. **Withdrawal.** A withdrawn distribution's bundle is no longer served and
   the withdrawal is journaled; destinations act on the notice themselves.
8. **Policy.** A bundle is an export of the release's files. Every request
   for its document or its bytes re-checks each file as the caller under its
   repository's current grants, review, decisions and lifecycle, as
   promotion does, and every object a VCS tag reaches. A file since denied,
   retired or held for review withholds the whole bundle (`409`) until
   policy allows it again. Before DEFECT.0212 the bundle carried such a file.
   The check is one query per release beside a grant read per repository,
   so a release of 1000 files costs no more to bundle than before.
