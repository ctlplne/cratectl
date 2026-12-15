# 0121: Proxy CocoaPods CDN sources

Status: accepted. Local macOS ARM64 evidence with stock CocoaPods 1.17.0;
no Linux replay yet.

## Problem

GOAL requires CocoaPods proxies (FMT.COCOAPODS.PROXY). Consumers should be
able to point a Podfile at cratectl and receive pods from an upstream CDN
source with cratectl's caching, policy and audit.

## Decision

1. **Repository.** A proxy repository with `format: cocoapods` names an
   upstream CDN source in `settings.upstream` and serves the same CDN layout
   as hosted repositories (ADR 0120). It is read-only.
2. **Indexes and podspecs.** `all_pods.txt`, the shard files and each
   podspec are fetched from the upstream on demand and cached under the
   repository's cache policy. Podspecs must be JSON naming the requested pod
   and version.
3. **Archives.** When a podspec's source is an HTTP archive inside the
   upstream or a configured download source, the proxy fetches it into
   `pods/NAME/VERSION/NAME-VERSION.tar.gz`, verifying a declared SHA-256 and
   checking the archive without extracting it, and serves the podspec with
   its source replaced by that cached archive and its digest.
4. **Other sources.** Podspecs whose source is git or another scheme are
   served unchanged; CocoaPods fetches those sources itself and cratectl
   neither caches nor governs their bytes.

## Consequences

Most public trunk pods use git sources, so a proxy of the public CDN caches
indexes and podspecs but not their sources. Private CDN sources that publish
HTTP archives, including cratectl hosted repositories, are fully cached.
