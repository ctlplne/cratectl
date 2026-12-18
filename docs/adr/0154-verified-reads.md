# 0154: Skip re-hashing files verified unchanged

Status: accepted. Local macOS ARM64 evidence; no Linux replay yet.

## Problem

`OpenVerified` hashed every object in full before any response. Each
download therefore read the file twice: once to verify it and once to send
it. The standard profile measured large-object transfer at 42% (1 GiB) and
72% (10 GiB) of a direct HTTP path. GOAL section 17 asks for 80%, with
intake work kept outside the already-approved cache-hit path. The
operator's integrity sweeps already re-verify stored bytes on their own
schedule.

## Decision

1. **Remember a verified file.** After a full SHA-256 match, the blob store
   remembers the file's identity per tenant and object: device, inode,
   size, modification time and change time. It does so only if the identity
   was unchanged across the hash.
2. **Skip only an unchanged file.** A later read of a file with exactly
   that identity, within ten minutes, is not hashed again. Any write,
   metadata change, replacement or restore changes the identity. Ordinary
   (unprivileged) code cannot keep a change time as it was.
3. **Racy files.** A file whose change time is less than two seconds older
   than the check is not remembered. Coarse filesystem timestamps therefore
   cannot hide a change made just after it.
4. **Forgetting.** A failed read check, a failed existing-object check, or
   a sweep that finds an object corrupt forgets that object, so its next
   read is fully checked.
5. **Bounds.** At most 65,536 objects are remembered per process, evicting
   the least recently used. Each new verification also evicts, from the
   least recently used end, entries past the TTL. The cache then holds
   about the last ten minutes' verifications, rather than filling its bound
   with expired entries when reads spread over many objects. Without a change time (Windows and other
   platforms), every read is fully checked.

## Consequences

- **What is still caught.** Corruption that changes anything the filesystem
  records is still caught at the next read.
- **What waits longer.** Corruption that changes nothing it records (silent
  media errors) waits for the next full check. That happens at most ten
  minutes later, or at the next integrity sweep.
- **Repeated reads.** A repeated read of a large object now costs one pass
  instead of two, and can use the kernel's zero-copy send.
- **Not yet measured.** The standard profile's large-object step has not
  been re-run with this change.
