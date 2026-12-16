# 0137: Migrate from Artifactory

Status: accepted. Local macOS ARM64 evidence with a real Artifactory OSS
server (on PostgreSQL) in containers; no Linux replay yet.

## Problem

GOAL section 9 requires migration from Artifactory (MIGRATE.ARTIFACTORY)
with planning, resumable copying, verification, cutover and rollback, as
for Nexus (docs/operator/migration-nexus.md).

## Decision

1. **Command.** `cratectl migrate-artifactory plan|sync|verify|cutover|rollback`
   shares the Nexus migration's plan, checkpoint, copy and verification
   machinery. Only the source access differs.
2. **Inventory.** Repositories come from `/artifactory/api/repositories`
   (local becomes hosted, remote becomes proxy, virtual becomes group).
   Files come from a bounded walk of the folder and file info APIs, which
   every edition serves, with each file's size and SHA-256. Copies are
   downloaded from `/artifactory/REPO/PATH` and checked against that
   SHA-256.
3. **Cutover.** Where the edition allows it, cutover blacks out the mapped
   repositories and rollback lifts the blackout. Artifactory OSS rejects that
   API, so cutover refuses until the operator freezes writes by hand and
   passes `--source-frozen`. Cutover then records a fingerprint of the
   mapped source inventory, and rollback reports whether the source changed
   since cutover.
4. **Scope.** Hosted generic and Maven repositories are migrated. Security
   settings and other formats appear in the plan as unsupported.

## Consequences

Customers on any Artifactory edition can plan, copy and verify. On
editions without the repository configuration API, the source freeze is
the operator's step, and cratectl detects whether it held.
