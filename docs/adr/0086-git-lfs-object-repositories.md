# 0086: Serve hosted Git LFS object repositories

Status: accepted. Hosted objects through the batch API and basic transfers.
Local macOS ARM64 evidence with stock Git and git-lfs; Linux and CI replay
pending. Proxies are ADR 0107, groups ADR 0108 and replication ADR 0109.
Hosted repositories serve the file-locking API.

## Problem

FMT.GIT-LFS requires Git LFS repositories that stock `git` and `git-lfs` use
unchanged. Git LFS keeps large file contents outside Git:
- Git stores small pointer files;
- the client asks an LFS server for transfer actions over the batch API
  (`POST {lfs.url}/objects/batch`);
- it then moves bytes with the returned actions.

The Git repository itself can live anywhere.

## Decision

1. **Endpoint.** A hosted repository with `format: git-lfs` serves the batch
   API at `/lfs/REPOSITORY/objects/batch`. Projects commit `.lfsconfig` with
   `lfs.url` set to `/lfs/REPOSITORY`; Git hosting stays where it is.
   cratectl does not host Git repositories.
2. **Objects.** An object is an artifact at
   `objects/OID[0:2]/OID[2:4]/OID`, where the object ID is the lowercase
   SHA-256 of its bytes and also the artifact digest. Only `sha256` is
   accepted (409 otherwise). Batches hold 1–100 objects in at most 1 MiB.
   Objects must be non-empty, since Git LFS keeps empty files in Git.
3. **Transfers.** Only the `basic` adapter is offered. Actions are hrefs under
   `/lfs/_grant/`: five-minute grants sealed to the tenant, credential,
   repository, object ID, size and operation (`download`, `upload` or
   `verify`), like Terraform grants (ADR 0084). The client's credential never
   appears in a response.

   A grant authorizes nothing by itself. On redemption the credential is
   authenticated again, and the repository, object and policy are read as
   they are now. A grant redeemed with the wrong method is refused.
4. **Upload.** The batch POST is admitted as a read, so readers can download.
   An upload batch then requires a writer role and the repository write
   authorization, and redeeming an upload grant checks both again.
   - The body is staged and synced under the declared ID and size. Bytes that
     do not hash to the ID, or have another length, never commit (422).
   - The object then commits through the mutation journal.
   - An object the repository already holds gets no upload action, so the
     client skips it.
   - `verify` succeeds only once the object has committed.
5. **Download.** Each object resolves through the shared read path, so review,
   denial and lifecycle apply, and policy is checked again just before bytes
   are served. A refusal is a per-object error in the batch response: 404 for
   missing objects, 410 for deleted ones (an upload batch refuses them too, so
   only lifecycle restore brings them back) and 403 for denied or unreviewed
   ones. Batch-level
   errors are Git LFS JSON (`{"message": ...}`), and 401 responses carry
   `WWW-Authenticate: Basic` so Git's credential helper supplies the token.

6. **Locks.** A hosted repository serves the Git LFS locking API under
   `locks`: create (`POST locks`), list (`GET locks`, by path or ID, in
   pages), verify (`POST locks/verify`, which splits locks into the caller's
   own and others') and unlock (`POST locks/ID/unlock`). Creating, verifying
   and unlocking need write access; listing needs read access. Only a lock's
   owner may release it, or an administrator with `force`. A path holds one
   lock; a repository holds at most 10,000. Each lock and release is a
   journaled mutation of `cratectl.git_lfs_locks` under forced RLS in
   migration 22. Stock git-lfs verifies locks before a push and refuses to
   push a file another writer has locked.

## Consequences

- Deny, delete and restore an object through the shared decision and
  lifecycle APIs. A clone then fails to check out a denied file rather than
  receive its bytes.
- Groups and proxies answer the locking API with 404, which stock git-lfs
  treats as an unsupported server. SSH transfer (`git-lfs-transfer`) and
  other transfer adapters remain. See ADR 0107 for proxies and ADR 0108 for
  groups.
- Locks are not scoped by ref: one lock on a path covers every branch.
