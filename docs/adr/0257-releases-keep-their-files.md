# 0257. Keep the files that a release needs out of policies and purges

Status: accepted. Extends ADR 0135, ADR 0155 and ADR 0156.

## Problem

A release names exact files. It is promoted, distributed and rolled back to by
reading them again, under the policy of that moment. Collection already kept
their bytes. But a retention policy retired the files like any others, also those
of the release that a stage was serving, and a purge then closed their paths for
good. The bytes were still there, and nothing could use them.

## Decision

1. A policy treats a version as `referenced` when a release names one of its
   files. In a stage's repository this protects the copies of the release that
   the stage serves now. Copies of earlier ones follow the policy, so a policy
   on such a repository still has an effect. They can be restored.
2. A purge skips every file that a release names, and every copy that a
   promotion made, whichever release the stage serves. A purge is for good, and
   a stage may go back to any release that it served.
3. A person can delete a released file. That can be undone. The preview counts
   the releases that need it, including some that the person may not see, and the
   status of the stage names the file.
4. A copy is recognized by its digest, because some formats store it at another
   path.

## Consequences

- Releases are never deleted, so the files that they name stay until somebody
  deletes them, and their paths stay restorable.
- Each preview of a policy or purge reads the manifests of the tenant's releases
  once. With 5,000 releases of 100 files that took one to two seconds on a busy
  workstation. A run looks again before it retires a version, but only at
  releases that were made or served since.
- `referenced` covers three causes: an image index, a Nix store path and a
  release. A word of its own would have needed a new schema.
