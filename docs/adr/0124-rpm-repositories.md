# 0124: Hosted and group RPM repositories

Status: accepted. Local macOS ARM64 evidence with stock rpmbuild, rpmsign,
gpg and dnf from Fedora 43 (RPM 6.0.2) in a container, and curl; no Linux
replay yet.

## Problem

GOAL section 5 requires RPM repositories for dnf and yum clients with the
same governance as other formats (FMT.RPM.*). RPM repodata is derived
metadata. Repositories commonly rely on publisher-signed packages.

## Decision

1. **Layout.** A package is published with PUT at
   `Packages/FIRST-LETTER/NAME-VERSION-RELEASE.ARCH.rpm`, the canonical
   location named by its own header. Source RPMs are refused.
2. **Inspection.** `internal/rpm` reads the lead and the signature and main
   headers within 32 MiB. It never reads the payload or runs scriptlets. It
   renders the package's primary, filelists and other.xml entries once, at
   publication. The renderer reproduces stock createrepo_c 1.2.6 output
   byte for byte for the fixtures.
3. **Repodata.** `repodata/repomd.xml` and its gzip data files are assembled
   from current references in one read: denied, unreviewed and retired
   packages are absent. Data files are content-addressed
   (`repodata/SHA256-primary.xml.gz`), so a cached `repomd.xml` never names
   changed bytes; a stale name is 404 and dnf refetches.
4. **Signing.** cratectl never signs. Publishers sign packages with their
   own keys (rpmsign), and dnf verifies them with `gpgcheck=1` against the
   customer's key. For `repo_gpgcheck=1`, a hosted or group repository's
   administrator publishes the customer's public key at
   `repodata/repomd.xml.key` and a detached signature over the live
   `repomd.xml` at `repodata/repomd.xml.asc`, made with the customer's own
   key. cratectl accepts a signature only if it verifies the live
   `repomd.xml` with the published key, binds it to that `repomd.xml`'s
   SHA-256, and serves it only while that is still the live `repomd.xml`:
   any change to the repodata withdraws it until it is signed again, and
   restoring exactly the signed state serves it again. A replica keeps the
   source's binding, so it serves the signature only while its own
   repodata is byte-identical to the signed repomd.xml. A replica renders
   each package from its own reading of the header but keeps the source's
   publication time, and the revision is the newest package's publication
   time on both sides, so a replica holding the same packages renders the
   same repomd.xml and serves the source's signature. A replica that holds
   other packages, or another decision state, withholds it.
5. **Groups and replicas.** A group serves each location from the first
   member holding it consumably. A replica re-reads every package header and
   renders its own repodata instead of trusting the source's.

6. **Proxies.** A proxy caches the upstream `repomd.xml` under its cache
   policy. A data file is admitted only when its bytes match the SHA-256
   that the cached `repomd.xml` names for it, and a name it does not list is
   404. A package is admitted only when its header names the requested file.
   Denials and review apply when a package is downloaded. Upstream repodata
   is served unchanged, so a denied package stays listed but cannot be
   fetched.

## Consequences

Stock dnf installs from hosted, group and replica repositories with
per-repository grants, decisions and lifecycle. With signed repository
metadata, dnf's `repo_gpgcheck=1` installs from hosted and group repositories
and refuses them while the signature is missing or stale. Proxies serve the
upstream's repodata unchanged and do not relay `repomd.xml.asc`, and
a replica serves the source's signed repository metadata while it holds the
same packages.

Against the public Fedora 43 Everything repository
(`https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/ARCH/os/`),
stock dnf5 installed jq and its dependency through a proxy, checking each
package's signature with the image's Fedora 43 key. The proxy admitted
Fedora's repodata under the SHA-256 values its `repomd.xml` names.
