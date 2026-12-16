# 0150: Migrate container images from Harbor

Status: accepted. Local macOS ARM64 evidence with stock Harbor 2.16.0 and
oras 1.4.0; no Linux replay yet.

## Problem

GOAL's migration journeys include Harbor (MIGRATE.HARBOR). Harbor holds OCI
images and artifacts in projects, so a file-asset copy like the Nexus,
Artifactory and Pulp migrations (ADRs 0137 and 0138) does not apply.

## Decision

`cratectl migrate-harbor plan|sync|verify|cutover|rollback`, with
`--map PROJECT=REPOSITORY` naming a cratectl OCI repository for each Harbor
project:

1. **plan** inventories the mapped projects' repositories, artifacts and
   tags through Harbor's API. It compares each with cratectl and records
   `copy`, `skip` or `conflict` (a tag already pointing elsewhere).
2. **sync** copies each artifact through Harbor's registry API, using its
   token service. Index children are copied recursively, before the index.
   Every manifest's and blob's SHA-256 is checked against its digest, and
   cratectl checks blobs again on upload. Tags are then applied. Progress is
   checkpointed, and conflicting tags are left unchanged.
3. **verify** checks that every digest and tag resolves to the same digest
   at cratectl.
4. **cutover** and **rollback** switch Harbor's system read-only mode, and
   only with `--authorize-source-change`.

## Consequences

Harbor users move images and OCI artifacts, multi-platform indexes
included, with digests preserved and Harbor frozen during the final pass.
Harbor's robot accounts, project members, replication rules and scan
results are not migrated. Translate access into cratectl grants explicitly.
