# 0126: Proxy upstream APT archives

Status: accepted. Local macOS ARM64 evidence with stock apt 3.0.4 (Debian 13)
in a container; no Linux replay yet.

## Problem

GOAL section 5 requires APT proxies (FMT.APT.PROXY). The upstream archive
signs its own InRelease, and apt must keep verifying that signature against
the archive's key.

## Decision

1. **Repository.** An APT proxy names an upstream archive base in
   `settings.upstream` and serves its layout unchanged: `InRelease` (flat) or
   `dists/SUITE/InRelease`, the indexes under them, and packages. It is
   read-only and takes no `debian_distribution`.
2. **InRelease.** The upstream InRelease is cached under the repository's
   cache policy and served byte for byte, so apt verifies the archive's own
   signature. cratectl reads only its SHA256 entries.
3. **Indexes.** An index, including a `by-hash/SHA256/` path, is admitted only
   when its bytes match the SHA-256 that the cached InRelease names for it.
   A path the InRelease does not name is 404. `Release` and `Release.gpg` are
   not served, so apt uses InRelease.
4. **Packages.** A `.deb` is admitted only when its control file names the
   requested file: either the archive's `NAME_VERSION_ARCH.deb` without the
   epoch, or cratectl's hosted pool path. Denials and review apply at
   download. The upstream index still lists a denied package, but apt cannot
   fetch it.

5. **Control members.** Packages may compress their control member with
   gzip, xz (dpkg's default) or zstd, and their data member with any
   compression dpkg writes. The control member is read within 4 MiB, so an
   expansion past that bound is refused. Only the control member is
   decompressed.

## Consequences

Proxies of public archives keep the archive's signature chain. A denial
shows to apt as a failed download rather than a missing package.

Against the public Debian trixie archive (`https://deb.debian.org/debian/`),
stock apt 3.0.4 installed jq and its dependencies through a proxy. It
verified the archive's own InRelease signature, the proxy admitted the 9.6 MB
arm64 package index under the digest that InRelease names, and Debian's
xz-compressed control members were read.
