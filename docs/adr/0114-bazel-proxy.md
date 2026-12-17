# 0114: Proxy Bazel registries by pinned integrity

Status: accepted. Local macOS ARM64 evidence with stock Bazel 9.3.3 against
a cratectl hosted registry upstream; no Linux replay yet.

## Problem

GOAL requires Bazel proxies (FMT.BAZEL.PROXY). An upstream registry's
`source.json` names an archive URL, often on another host, with its
`integrity`, and may name patch and overlay files in the registry. A proxy
must serve only bytes that match those integrities, must not send the
source credential elsewhere, and must not let Bazel fetch the archive around
it.

## Decision

1. **Repository.** A `bazel` repository in `proxy` mode has one upstream
   registry and optional download sources for archive hosts.
2. **Registry files.** `metadata.json`, `MODULE.bazel` and `source.json` are
   filled through the shared retrieval lease and cache windows and validated
   first: metadata keeps only valid, unique versions and their yank reasons;
   a `MODULE.bazel` must declare the requested name and version; a
   `source.json` must be an archive source with `sha256-` integrity, an
   archive URL inside the upstream or a download source whose file name has
   a recognizable suffix, a bounded strip prefix, and patches and overlay
   files with `sha256-` integrity at safe paths. Other algorithms and source
   types are refused.
3. **Pinned locators.** The served `source.json` names
   `archives/NAME/VERSION/sha256/DIGEST/FILE` in the proxy, keeping the
   upstream file name so Bazel recognizes the archive type. An archive,
   patch or overlay request is admitted only when the current `source.json`
   names that digest, and the fill streams the bytes under it: different
   bytes fail with `upstream_integrity_failure`. Archives are fetched with
   the matching download source's own credential. An archive URL may
   redirect, as GitHub release downloads do: the proxy follows at most five
   redirects, each to a URL inside a configured download source, the most
   specific by path, with that source's credential and no other; a signed
   URL with a query is followed only to a source that allows signed queries.
4. **Policy.** Current decisions, review and lifecycle apply to every proxied
   file and archive. The proxy is read-only.

## Consequences

- A stock Bazel journey builds a module through a proxy whose registry names
  a patch and an overlay and whose archive URL redirects to a signed URL on
  another download source.
- Stock Bazel 9.3.3 resolves its module graph through a proxy of the public
  Bazel Central Registry (`https://bcr.bazel.build/`) whose download sources
  are GitHub's (`github.com`, `codeload.github.com`, and the signed-query hosts
  `release-assets.githubusercontent.com` and `objects.githubusercontent.com`),
  and a local denial of a cached archive stops a build until it is lifted.
- Bazel keeps archives it verified in its repository cache, so a denial
  stops a client only once that cache lacks the archive.
