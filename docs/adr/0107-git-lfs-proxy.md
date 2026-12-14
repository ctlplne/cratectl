# 0107: Proxy remote Git LFS servers by verified object

Status: accepted. Local macOS ARM64 evidence with stock Git and git-lfs
against a cratectl hosted repository as the remote; no Linux replay and no
replay against a public Git host yet.

## Problem

GOAL requires Git LFS proxies (FMT.GIT-LFS.PROXY). A proxy gives stock
`git-lfs` one LFS endpoint that serves a remote LFS server's objects from a
durable cache, under cratectl's policy, and keeps serving cached objects
while the remote is down.

A remote LFS server hands out transfer actions: URLs, often on another host
(a storage service) with a signed query, and headers to send with them. A
proxy that followed any action could be steered to any address with the
remote's credential.

## Decision

1. **Endpoint.** A repository with `format: git-lfs` and `mode: proxy`
   serves the batch API at `/lfs/REPOSITORY`, like a hosted one (ADR 0086).
   Its approved upstream URL is the remote LFS endpoint, the URL under which
   the remote serves `objects/batch` (for a Git host, usually the repository
   URL followed by `.git/info/lfs`).
2. **Batch.** A download batch answers each object from the proxy:
   - a cached object resolves as a hosted object does, so review, denial and
     lifecycle give per-object `403` and `410` errors;
   - an object the remote recently reported missing is a per-object `404`
     for the negative cache lifetime, without asking the remote again;
   - any other object gets a five-minute download grant (ADR 0086).

   The batch never fills objects itself, so it answers quickly. An upload
   batch answers `405`: a proxy is read-only.
3. **Fill.** Redeeming a download grant for an uncached object fills it:
   - the proxy posts a one-object download batch to the remote with its
     configured credential, and refuses redirects;
   - a per-object `404` or `410` from the remote is a cached negative;
   - the `download` action's URL must lie inside the upstream URL or one of
     the repository's download sources, with a signed query only where that
     authority allows one. The most specific authority is chosen and only
     its own credential is sent. An action's `Authorization` header replaces
     it; connection, cookie, range and conditional headers are refused. At
     most 16 action headers are sent. Action redirects are not followed;
   - the bytes are staged under the object ID and requested size, and commit
     only if they hash to the ID and have that size. The completing
     transaction checks again that the object's path is derived from its
     digest.
4. **Cache.** An object ID names its bytes, so a cached object never
   changes and is never fetched again: an expired cache entry is renewed
   from the cache without asking the remote. Cached objects are served with
   the remote down. A failed fill is retried after two seconds.
5. **Reads.** A filled object is served through the shared resolution path,
   so a review proxy holds filled objects until they are allowed.

## Consequences

- Integrity does not depend on the remote: only bytes that hash to the
  requested object ID are cached or served.
- A large uncached object is filled before its first byte is served; a
  client with a short activity timeout may need to retry it.
- ADR 0108 adds groups and preserves the distinction between a missing
  object and a remote deletion in the negative cache.
- File locking, SSH transfer, other transfer adapters, replication and a
  daemon restart remain planned.
