# 0138: Migrate from Pulp

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(all-in-one container); no Linux replay yet.

## Problem

GOAL section 9 requires migration from Pulp (MIGRATE.PULP).

## Decision

1. **Command.** `cratectl migrate-pulp plan|sync|verify|cutover|rollback`
   shares the Nexus and Artifactory migration machinery (ADR 0137).
2. **Inventory.** Repositories come from `/pulp/api/v3/repositories/`, and
   the plugin type is read from each repository's href. A file repository's
   latest version lists each file's relative path and SHA-256, and its
   artifact gives the size. Copies are downloaded through the repository's
   distribution in the content app, then checked against that SHA-256. File
   repositories map to generic repositories; other plugin types are
   reported as unsupported.
3. **Cutover.** Pulp cannot freeze a repository through its API. Cutover
   therefore refuses until the operator freezes writes by hand and passes
   `--source-frozen`. It then records a fingerprint of the mapped source
   inventory, and rollback reports whether the source changed since
   cutover.

## Consequences

Pulp file content migrates with digest verification. Other Pulp content
types (RPM, container, Python and others) need their own mappings.
ADR 0200 adds RPM, Python and container repositories.
