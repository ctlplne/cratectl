# 0157: Migrate npm, PyPI and Docker from Nexus, and translate roles explicitly

Status: accepted. Local macOS ARM64 evidence against Nexus Repository OSS
3.70.4 (linux/amd64 under emulation); no Linux replay yet.

## Problem

`cratectl migrate-nexus` copied hosted raw and Maven repositories only.
Other formats were reported as unsupported, and roles and users were only
inventoried. GOAL section 11 asks the importers to move the formats teams
actually host, to translate permissions without widening them, and to be
measured at scale.

npm and PyPI cannot be copied path for path. Nexus stores npm tarballs
under `NAME/-/NAME-VERSION.tgz` and Python distributions under
`packages/NAME/VERSION/FILE`. It serves package documents and simple
index pages that it builds from the stored files. cratectl must receive
each package through its own publication path, so that it inspects,
verifies and indexes the package like any other.

## Decision

1. **Packages go through cratectl's own publication APIs.**
   - Each npm tarball becomes one npm publication. Its document is taken
     from the tarball's version entry in the Nexus package document, and
     carries the dist-tags that name that version there.
   - Each Python distribution is streamed through the upload API with its
     name, version and SHA-256.
   - cratectl recomputes the digests, refuses a mismatch and builds its
     own package documents and index pages.
2. **Derived metadata is counted, not copied.** The plan counts Nexus
   package documents and index pages as `derived`. `sync` skips them.
   `verify` maps each source file to its cratectl path, so a complete
   verification means every package file arrived with identical bytes.
3. **Roles become grants only when the operator names them.** Pass
   `--grant ROLE=ACTOR` once per role. The plan follows the role's nested
   roles, at most 16 deep, and translates only `repository-view`
   privileges on mapped repositories:
   - `read` or `browse` grants read;
   - `add` or `edit` grants write, which cratectl gives only with read;
   - a privilege for every repository (`*`), an unmapped repository,
     `delete`, any application privilege, and write without read are not
     translated. The plan lists each one under `untranslated_privileges`.
   `sync` applies the translated grants with one idempotency key per
   grant. Users and passwords are never migrated.
4. **Docker repositories become OCI repositories.** Nexus serves each
   Docker repository's registry API under `/repository/NAME/v2/`, so the
   importer needs no connector port.
   - Each manifest asset, by tag or by digest, is one action. Its children
     and blobs are copied with it, and every digest is checked, by the
     manifest copy that Harbor migration uses (ADR 0150).
   - Blobs (`v2/-/blobs/...`) are counted as `referenced`; a blob that
     no manifest names is not copied.
   - A target tag that points elsewhere is a conflict and is never
     overwritten, with one exception: if this migration set the tag (the
     checkpoint records the digest) and the source has moved it since,
     sync follows the source. This lets `latest` move during an
     incremental migration.
   - Cutover sets the Docker repository's write policy like the others.
5. **Scale is measured and resumable.** One thousand 4 KiB assets
   planned in 3.6 to 3.7 s, synced in 35.6 to 43.6 s (23 to 28 assets/s)
   and verified in about 2 s, in two runs. A repeated sync copied
   nothing. Nexus ran under amd64 emulation on an ARM64 host, which
   bounds this rate. The checkpoint lets a larger migration resume where
   it stopped.

## Consequences

- npm and PyPI repositories migrate with their tags.
- Stock npm and pip consume the migrated packages from cratectl.
- A later sync copies only new versions and moves `latest` with them.
- Access never widens: anything not translated is listed for the
  operator to decide.
- Docker images, multi-platform indexes and attestations keep their
  digests, and stock ORAS reads them from cratectl.
- Users, cleanup policies, proxies and groups are not migrated.
