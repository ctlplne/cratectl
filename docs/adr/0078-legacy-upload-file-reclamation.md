# 0078: Reclaim legacy upload files no session can still import

Status: accepted. Implemented as part of staging reclamation (ADR 0076). Local
evidence only; no Linux or CI replay yet.

## Problem

Before immutable upload parts (ADR 0014), an OCI upload session appended its
body to `uploads/<id>`. Current code never writes there. It reads such a file
only once: when an old session that is still active continues, it imports the
session's acknowledged prefix as a part and moves the session to parts. After
that, or once the session is cancelled, completed or expired, nothing reads the
file again. These files remain forever.

## Decision

Staging reclamation also considers regular files under `uploads/` that an
inventory observed with an upload identifier name. Their entries carry
`"area": "uploads"`; staging entries omit the field, so staging previews and
recorded jobs are unchanged.

A legacy file is needed while its session row has `state='active'`,
`parts_version=0`, `offset_bytes>0` and an unexpired `expires_at`. Every path
that extends a session requires it to be unexpired, and `parts_version` only
rises, so a file that is not needed never becomes needed again. A file with no
session row is not needed either: new sessions never use `uploads/`.

- The preview excludes needed files as `upload_session_active`, in addition to
  the staging age and name rules.
- Before committing removal intent for a legacy file, the worker locks the
  session row with `FOR UPDATE` and rechecks. An operation claim that extended
  the session in a concurrent transaction commits first and is seen, so its
  file is kept.
- Removal uses the same inode, size and modification-time check as staging
  files, in the `uploads/` directory only.

## Consequences

- An unfinished old session keeps its file and can still finish.
- Removing a file is final; a forced revival of a session (not possible through
  the API) would find no prefix and fail rather than publish wrong bytes.
- Only the local filesystem object store exists in this checkout.
