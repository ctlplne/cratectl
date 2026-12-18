# 0186: Carry VCS tag closures in release bundles

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, two
installations, stock git, stock curl and stock OpenSSL. No Linux replay
yet.

## Problem

A release can name a VCS tag, and records every object the tag reaches as
its closure (ADR 0183). A release bundle carried only manifest files, so a
release with a VCS tag could not be distributed to another installation or
across an air gap (`release_not_bundled`). The tag alone is useless without
its objects, and the bundle document cannot list up to 100,000 objects
without outgrowing the signature it must fit (DEFECT.0206).

## Decision

1. **Document.** A tag's entry in the bundle document carries its closure
   record: the object count and the SHA-256 of its listing, as the manifest
   records them. A bundle with a tag is format `cratectl-release-bundle-v2`,
   so an importer that cannot carry closures refuses it rather than
   publishing the tag alone. Bundles without tags remain v1, byte for byte.
2. **Archive.** After the document and its signature, `closures/N` holds the
   listing of the tag at index N among the document's files: one
   `PATH DIGEST` line per object, in path order, exactly the text the signed
   digest covers. Every object's loose bytes follow the manifest's files
   under `files/SHA256`.
3. **Verification.** `cratectl dist-import` verifies the signature first,
   then each listing against its signed record. Each listed path must be an
   object of the tag's own repository name. Each object's bytes are checked
   against the listing's digest, and its git object name against its path.
   Nothing is published until all of that holds for every tag and file.
4. **Publication.** The importer builds one push per tag: the tag's ref
   update, then a pack of whole objects. It publishes the tag through the
   destination repository's `git-receive-pack`, a hosted VCS repository the
   `--map` names. The destination applies its own push checks: tag names,
   connectivity, immutability, policy and scanning. A tag it already holds
   at the same object is accepted unchanged, so imports can be repeated; a
   tag it holds at another object is refused.
5. **Bounds.** A listing is bounded by the release's object limit (100,000
   objects, each with its longest path), a loose object by the push object
   limit, and each tag's push by the push size limit (256 MiB, ADR 0152).

## Consequences

Stock git clones the imported tag from the destination with the source's
tag object, commit IDs and history. The receipt names the tag's file and
closure record, which the source accepts as for any file. A tag whose
objects exceed one push cannot be imported.
