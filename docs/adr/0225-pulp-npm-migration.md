# 0225: Migrate Pulp npm repositories

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(pulpcore 3.126.0, pulp_npm 0.12.0) and stock npm; Linux replay pending.

## Problem

`cratectl migrate-pulp` refused npm repositories. The importer read npm
content only from Nexus Repository's layout, and its rule that only Nexus
sources read npm kept Pulp out. Pulp's distribution serves each tarball
at its relative path, `NAME/-/NAME-VERSION.tgz`, and names the versions'
`dist-tags` in a package document under the distribution.

## Decision

1. **Sources per format.** One table names which sources the importer
   reads each format from: npm from Nexus and Pulp; PyPI and Docker from
   Nexus; Pulp's RPM, Python, container, Debian and gem types from Pulp.
   Any source reads a format the table does not name. Artifactory npm
   stays unsupported rather than listed as empty.
2. **Inventory.** A Pulp `npm` repository maps to a cratectl `npm`
   repository. Its latest version's packages are listed through the content
   API, each placed at the tarball path its name and version give. It
   downloads from the relative path Pulp records, which must lie inside
   the distribution, and carries its Pulp artifact's SHA-256 and size. Two
   packages with one name and version are refused. A package that Pulp
   serves at another path than the one it records fails to download rather
   than being skipped. pulp_npm 0.12.0 serves a tarball uploaded with an
   unusual relative path only at that path, while recording and advertising
   the npm path.
3. **Publication.** Each tarball is published through cratectl's npm API,
   as from Nexus, with the dist-tags that Pulp's package document gives
   the version.

## Consequences

- Stock npm installs migrated packages and their dependencies from
  cratectl.
- Pulp's Ansible content follows in ADR 0226; its Hugging Face content
  remains to be migrated.
