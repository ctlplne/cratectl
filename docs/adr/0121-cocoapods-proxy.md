# 0121: Proxy CocoaPods CDN sources

Status: accepted. Local macOS ARM64 evidence with stock CocoaPods 1.17.0
against a cratectl hosted upstream and the public CDN
(`https://cdn.cocoapods.org`); no Linux replay yet.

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
   and version. Redirects, such as the public CDN's to jsDelivr, are followed
   only to the upstream and configured download sources.
3. **Archives.** When a podspec's source is an HTTP archive inside the
   upstream or a configured download source, the proxy serves the podspec
   with its source replaced by its own archive URL
   `pods/NAME/VERSION/NAME-VERSION.tar.gz`, keeping a declared SHA-256. The
   archive is fetched only when it is downloaded: CocoaPods reads the
   podspec of every version a requirement admits, and fetching each one's
   archive would multiply the transfer. The fetch verifies a declared
   SHA-256 and checks the archive without extracting it.
4. **Git sources.** A git source whose https repository URL lies under one
   of the repository's `pod_git_archives` prefixes, with exactly one tag or
   full commit and no other source key, is cached as in item 3 through that
   host's archive in GitHub's layout:
   `https://HOST/OWNER/REPO/archive/refs/tags/TAG.tar.gz` or
   `.../archive/COMMIT.tar.gz`. Each prefix must lie inside the upstream or
   a download source.
5. **Other sources.** Git sources with submodules or only a branch, other
   git URLs and other schemes are served unchanged; CocoaPods fetches those
   sources itself and cratectl neither caches nor governs their bytes.

## Consequences

- Stock CocoaPods installs Moya and its Alamofire dependency from the public
  CDN through a proxy that caches both pods' GitHub tag archives; only the
  selected versions' archives are fetched.
- A GitHub archive omits submodules, files marked `export-ignore` and Git LFS
  content, and its top-level directory, which CocoaPods flattens. Archives
  with links are refused, so such pods fail through the proxy.
- Tags can move and GitHub may regenerate archives: without a declared
  SHA-256, a changed archive replaces the cached one at its next fetch after
  the fresh window, as a new digest with its own decisions.
- Only GitHub's archive layout is supported; GitLab and other hosts are
  served unchanged unless they serve the same layout.
- A proxy can be a group member next to hosted repositories (ADR 0120). It
  answers only for pods no hosted member owns, under the group's namespace
  owners and review, so a public pod cannot shadow a private one.
- CocoaPods fetches up to 200 podspecs at once, so a public CDN proxy needs
  the server's transfer concurrency sized for that burst.
