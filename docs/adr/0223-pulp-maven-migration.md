# 0223: Migrate Pulp Maven repositories

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(pulpcore 3.126.0, pulp_maven 0.41.0) and stock Maven 3.10.0; Linux replay
pending.

## Problem

`cratectl migrate-pulp` shares its format table with the Nexus importer,
where `maven` names a supported format. A Pulp Maven repository therefore
planned as supported, but the Pulp lister had no case for it and listed no
files. The plan showed no assets, sync copied nothing, and verify reported
the empty mapping complete, so cutover could go ahead with nothing moved
(DEFECT.0218). The same empty listing let verify pass a mapping of any
Pulp type the importer does not read. Pulp's Maven deploy endpoint also keeps a
`maven-metadata.xml` for each artifact with its MD5, SHA-1 and SHA-256
files.

## Decision

1. **Inventory.** A Pulp `maven` repository maps to a cratectl `maven`
   repository. Its latest version's Maven artifacts and metadata files are
   listed through the content API. Each is placed at its Maven path,
   `GROUP/ARTIFACT/VERSION/FILE` with the group's dots as directories, or
   `GROUP/ARTIFACT/FILE` for metadata without a version. Each carries its
   Pulp artifact's SHA-256 and size; one without them is refused. Every
   path segment must be usable, and two files at one path are refused.
   Repository-level files Pulp derives under `.meta/`, such as Maven's
   prefix file `.meta/prefixes.txt`, belong to no coordinate and are not
   copied.
2. **Download and publication.** Files download from the repository's
   distribution at the same path, and are published as the Nexus Maven
   importer publishes them.
3. **Checksum files are derived.** cratectl computes every Maven file's
   checksums and serves them at the checksum paths; it stores no checksum
   file. So a Maven checksum file (`.md5`, `.sha1`, `.sha256`, `.sha384`,
   `.sha512`) from any source, Pulp, Nexus or Artifactory, is derived: it
   is neither copied nor verified. Before, it was planned as a copy, and
   cratectl refused the copy of a metadata checksum file with
   `checksum_mismatch` (DEFECT.0219).
4. **Unread types.** Listing a Pulp repository type the importer does not
   read is an error, never an empty inventory. A verify that maps one now
   fails instead of reporting it complete.

## Consequences

- Stock Maven resolves migrated artifacts and their dependencies from
  cratectl.
- Pulp's gem content follows in ADR 0224; its ansible, npm and Hugging
  Face content remain to be migrated.
