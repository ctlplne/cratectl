# 0244. Purge container images and the layers nothing names

Status: accepted. Extends ADR 0156 to OCI repositories.

## Problem

A deleted image stayed on disk for ever. ADR 0156 left OCI repositories out,
because tags and layer records also name the bytes and images share layers.
The chunks of every upload, finished or abandoned, were kept too.

## Decision

1. **Images.** A purge takes manifests and layers that were retired long enough
   ago and that no hold protects, as for other formats. One that a kept index
   names waits until the index is purged, because restoring the index needs it.
   Kept means live or retired but not purged.
2. **Layers.** A purge also takes a live layer that no kept manifest of the
   repository names, once it is older than a reclamation's minimum age of 24
   hours and 5 minutes. A push stores its layers first, and no transfer lasts
   longer. While a manifest is kept whose structure was never checked, no layer
   goes, because nobody knows what that manifest names.
3. **One level at a time.** Each purge is previewed and applied against exactly
   what it saw. The next purge finds what the last one set free.
4. **Coming back.** A purged manifest stays closed like any purged version. A
   purged layer reopens when somebody stores its bytes again: its name is its
   digest, so it can never name other bytes, and a new image often shares an old
   layer. A denied digest stays denied. If the bytes are being collected at that
   moment, the upload is refused as busy.
5. **References.** A tag of a purged manifest no longer keeps its bytes. The
   chunks of an upload keep theirs only while the upload can still go on.
6. **Replicas** keep unnamed layers. A replica takes layers from its source and
   would otherwise refuse the next image that uses one.

## Two repairs this needed

- Integrity sweeps also checked purged content, of every format, and reported
  its collected bytes as missing. They now check only what must have bytes.
- Purged content still counted against a repository's quota, against the
  documentation.

## Consequences

A client may find an old unnamed layer in the registry and skip its upload just
before a purge takes it. Its image is then refused, and the next push succeeds.
Signatures and SBOMs that refer to a purged image are images of their own and are
retired by themselves. No schema change is needed.
