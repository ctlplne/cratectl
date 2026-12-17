# 0110: Proxy Hugging Face Hub repositories by pinned revision

Status: accepted. Local macOS ARM64 evidence with stock huggingface_hub
against a cratectl hosted Hub upstream; no Linux replay yet.

## Problem

GOAL requires Hugging Face proxies (FMT.HUGGINGFACE.PROXY). A Hub serves a
model or dataset repository's revision through `api/{models|datasets}/NS/NAME/revision/REV`,
its files through `api/.../tree/SHA?recursive=true` and each file's bytes
through `NS/NAME/resolve/SHA/PATH`. Branches move; a commit SHA does not. A
tree names each file's git blob ID and size, and an LFS file's SHA-256. A
proxy must serve only bytes it verified against that tree, keep serving
admitted revisions when the Hub is down, and never load or deserialize model
files.

## Decision

1. **Repository.** A `huggingface` repository in `proxy` mode has one
   upstream: a Hub endpoint such as `https://huggingface.co/` or another
   cratectl hosted Hugging Face endpoint. Clients set `HF_ENDPOINT` to
   `/huggingface/REPOSITORY` exactly as for hosted repositories. The proxy is
   read-only: creation, preupload, LFS batch and commit answer `405`.
2. **Revision catalog.** Reading `NS/NAME` at revision `REV` (`main` or a
   40-character commit) fills `hf-proxy/{models|datasets}/NS/NAME/revisions/REV`
   through the shared fenced retrieval lease and cache windows. The fill asks
   the upstream for the revision's commit SHA, then for the recursive tree at
   that SHA, following at most 20 `Link` pages. The catalog is canonical JSON
   naming the commit and every file's path, size, blob ID and, for LFS files,
   SHA-256. It is refused unless every path is a valid relative Hub path, no
   path repeats or is both a file and a directory, sizes are bounded, blob
   IDs are 40-character hexadecimal and SHA-256 values 64-character
   hexadecimal, and there are at most 20,000 files.
3. **Pinned objects.** A file is cached at
   `hf-proxy/{kind}/NS/NAME/objects/sha256/SHA256` when the tree gave its
   SHA-256, and otherwise at `.../objects/blob/BLOBID`. A fill names a
   catalog generation the request admitted, finds the file there and fetches
   `resolve/COMMIT/PATH` from the upstream. LFS bytes must equal the SHA-256
   and size; other bytes must hash to the git blob ID and match the size.
   Different bytes fail with `upstream_integrity_failure` and nothing is
   cached. A cached object is fetched again only after its cache window, and
   must verify again against the catalog that admitted it.
4. **Reads.** `info`, `revision` and `tree` are answered from the catalog
   with the upstream commit SHA as the revision. `resolve` sets
   `X-Repo-Commit`, `X-Linked-Etag` (the SHA-256 for LFS files, the blob ID
   otherwise) and `X-Linked-Size`. `HEAD` answers from the catalog without
   fetching bytes; `GET` fills the object and serves it through the shared
   read path, which applies current decisions, review and lifecycle. Listing
   models or datasets is not offered by a proxy.
5. **Caching.** Catalogs and objects follow the shared retrieval cache
   windows. Like other proxies, a source that sends `no-store` is cached only
   when the repository sets `allow_no_store`; cratectl's own hosted Hub API
   marks authenticated responses that way. Only transient failures (5xx and
   transport errors) are served stale. A source that rejects the proxy's
   credential fails the request once the catalog expires. An uncached object
   is unavailable.

## Consequences

- Stock hf downloads a public model from `https://huggingface.co/` through
  the proxy. The Hub redirects each file download, small files to its own
  resolve cache with a query and large ones to signed CDN or Xet-bridge
  storage; the proxy follows a redirect only to a configured download
  source, with that source's credential and, for a query, only where the
  source allows signed queries.
- Clients use ordinary downloads (`HF_HUB_DISABLE_XET=1`): the Xet protocol,
  gated repositories and branches other than those the upstream resolves
  are not supported.
- An upstream 401 is a failure, never a cached absence.
- Groups are ADR 0111; an upstream outage is served stale within the stale
  window. Linux replay remains planned.
