# 0222: Migrate Pulp Debian repositories

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(pulpcore 3.126.0, pulp_deb 3.11.1) and stock apt 3.0.4; Linux replay
pending.

## Problem

`cratectl migrate-pulp` moved file, RPM, Python and container content
(ADRs 0138 and 0200). MIGRATE.PULP also names Pulp's other content types.
This decision covers Debian packages. Two things differ from the formats
already migrated:

- Pulp serves a Debian package only through a publication, and where it
  serves it depends on the publication. A simple publication serves every
  package under `pool/all/`. A structured one serves each package under the
  pool of its release component, for example `pool/main/`.
- cratectl accepts a Debian package only at the pool path its control
  stanza names: `pool/PACKAGE/VERSION/ARCHITECTURE/PACKAGE.deb`.

## Decision

1. **Inventory.** A Pulp `deb` repository maps to a cratectl `apt`
   repository. Its latest version's packages are listed through the content
   API, each with its package, version, architecture, SHA-256 and size. Each
   is published at its cratectl pool path, which must be valid. Two
   packages that name the same pool path are refused.
2. **Download.** A package downloads from the distribution serving the
   repository's publication: under `pool/all/` for a simple publication,
   or for a structured one under its release component's pool, taking the
   component first by name when there are several. The package's relative
   path must lie inside Pulp's pool. A publication of an older repository
   version is refused, rather than leaving the new packages to fail later.
   So is a publication that is neither simple nor structured, and a
   structured one that serves a package in no release component.
3. **Publication.** Each package is PUT at its pool path. cratectl reads
   its control stanza and refuses a package naming another path, and the
   importer checks that cratectl stored the verified SHA-256, as for RPM.

## Consequences

- Stock apt installs migrated packages from cratectl once the repository
  is signed, as for any hosted APT repository.
- Pulp's Maven content follows in ADR 0223; its ansible, gem, npm and
  Hugging Face content remain to be migrated.
