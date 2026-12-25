# 0268. What a bucket tells, and what stays behind in it

Status: accepted.

## Problem

Three things went wrong between cratectl and its bucket without anybody being told the
truth:

- If the encryption key of older objects was missing from the configuration, as after a
  restore on a new machine, each of them was reported as damaged, with the advice to
  restore it from another source.
- If the connection to the bucket broke while an encrypted object was read, an integrity
  check called the object corrupt.
- A server that was killed in the middle of a large upload left the parts in the bucket.
  No listing of objects shows them, and they take space until somebody gives them up.

## Decision

1. The envelope of an encrypted object names its key. If that key is not configured, a read
   answers `503 encryption_key_missing`, the server's log names the key once, and an
   integrity check reports a read error, not damage.
2. An error of the connection stays what it is. Only an object whose bytes are wrong, or
   that ends too early, is damaged.
3. Every server looks for unfinished uploads when it starts and every six hours, and gives
   up those that began more than 48 hours ago. No upload can take that long, because a
   request ends after 24 hours at most. Only uploads of cratectl's own objects below its
   prefix are touched, because a bucket can have other users.

## Consequences

- Another key under the same name cannot be told from damage.
- The credential for the bucket needs the right to list unfinished uploads
  (`s3:ListBucketMultipartUploads`) and to give them up (`s3:AbortMultipartUpload`). Without
  it the log says so, and everything else works.
