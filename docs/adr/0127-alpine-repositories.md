# 0127: Hosted and group Alpine repositories

Status: accepted. Local macOS ARM64 evidence with stock abuild 3.16 and
apk-tools 3.0.9 from Alpine 3.23 in a container; no Linux replay yet.

## Problem

GOAL section 5 requires Alpine (APK) repositories (FMT.APK.*). apk verifies
every APKINDEX.tar.gz against keys in /etc/apk/keys, and cratectl never
signs.

## Decision

1. **Packages.** A writer publishes an abuild v2 package (signature,
   control and data gzip members) at `ARCH/NAME-VERSION.apk`, as named by
   its `.PKGINFO`. Packages whose architecture is noarch go under `noarch/`,
   and every architecture's directory also serves them. `internal/apk` reads
   only the signature and control members. It renders the package's index
   entry, including its `Q1` control checksum, identical to stock `apk index`
   for the fixture.
2. **Index signing.** For each architecture, cratectl serves the live
   unsigned index at `ARCH/APKINDEX.unsigned.tar.gz`. The administrator signs
   it with `abuild-sign` and publishes it at `ARCH/APKINDEX.tar.gz`. The
   signed index is accepted only while its unsigned part is the live index,
   and is served only while that stays true. A denial, review requirement or
   retirement returns 409 until the administrator re-signs.
3. **Groups.** A group's index merges its hosted members' consumable
   packages, each file name from the first member holding it. The group's
   administrator signs the group's own index. Packages are served from the
   owning member.
4. **Replication.** Alpine repositories replicate. A replica re-inspects
   every package and serves the source's signed index only while its own
   index matches it.

5. **Proxies.** A proxy caches each upstream `ARCH/APKINDEX.tar.gz` under
   its cache policy and serves it unchanged, so apk verifies the upstream's
   own signature. A package is admitted only when its control checksum
   equals the `C:Q1` entry a cached index lists for it. apk-tools 3 requests
   noarch packages under `noarch/`. The proxy finds those entries in any
   cached architecture index and fetches the package from that
   architecture's upstream directory, where Alpine archives keep noarch
   packages. Denials and review apply at download.

## Consequences

Stock apk installs from hosted, group and replica repositories with keys the
customer controls. Every index change requires the administrator to
re-sign.
