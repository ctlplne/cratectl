# 0128: opkg feeds

Status: accepted. Local macOS ARM64 evidence with stock opkg, usign and
busybox from OpenWrt 24.10.5 in a container; no Linux replay yet.

## Problem

GOAL section 5 requires opkg feeds (FMT.OPKG.*) for OpenWrt and Yocto
devices. With `check_signature`, opkg verifies a feed's `Packages` against a
usign `Packages.sig` made by a key the device trusts, and cratectl never
signs.

## Decision

1. **Packages.** A writer publishes an `.ipk` file, either OpenWrt's gzip tar
   or the classic ar archive of `debian-binary`, `control.tar.gz` and
   `data.tar.gz`. It is stored at `NAME_VERSION_ARCH.ipk` as named by its
   control file. `internal/opkg` reads only the control file, and drops
   fields that the feed itself writes (Filename, Size, checksums, status).
2. **Index and signature.** `Packages` and `Packages.gz` are assembled from
   current references. The administrator signs `Packages` with usign and
   publishes `Packages.sig`. cratectl records the live `Packages` digest at
   publication and serves the signature only while that digest is still
   live; otherwise it returns 409 until the administrator re-signs. opkg
   verifies the signature itself.
3. **Groups and replicas.** A group's `Packages` merges its hosted members'
   consumable packages, each file name from the first member holding it,
   under the group's own signature. Replicas re-inspect every package. A
   replicated signature keeps the source's recorded binding, and the replica
   serves it only while its own `Packages` matches that binding.
4. **Proxies.** A proxy serves the upstream's `Packages`, `Packages.gz` and
   `Packages.sig` unchanged under its cache policy, so opkg verifies the
   upstream's key. A package is admitted only with the SHA256sum that the
   cached `Packages.gz` lists for it. Denials and review apply at download.

## Consequences

Stock opkg with signature checking installs from hosted, group, replica
and proxy feeds. Every index change requires the administrator to re-sign.
