# 0200: Migrate Pulp RPM, Python and container repositories

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(all-in-one container: pulpcore 3.126.0, pulp_rpm 3.39.5, pulp_python
3.38.3, pulp_container 2.30.2, registry token authentication on); no Linux
replay yet.

## Problem

ADR 0138 migrates Pulp file repositories only. MIGRATE.PULP also needs
Pulp's RPM, Python and container content. Two things differ from files:

- A Pulp RPM repository serves a package where its publication's layout
  puts it, while cratectl accepts a package only at its canonical location.
  The two can differ.
- Python distributions publish through cratectl's upload API, which needs
  each file's project and version.

## Decision

1. **Separate download paths.** A migration asset may carry a
   `download_path`, which is where the source serves it. Its `path` stays
   the name it is planned, checkpointed and verified under. Every copy is
   still checked against the source's SHA-256 and size before publication.
2. **RPM.** An RPM repository maps to a hosted RPM repository.
   - The inventory is the latest repository version's packages, with each
     package's name, version, release, architecture, file, SHA-256 and size.
   - Each package is published at its canonical location,
     `Packages/FIRST-LETTER/NAME-VERSION-RELEASE.ARCH.rpm`. cratectl reads
     the package header and refuses a package that names another location.
     The importer checks that cratectl stored exactly the verified digest.
   - The download path follows pulp_rpm's layout rules for the publication
     the distribution serves: nested alphabetically (the default), flat, or
     nested by the first six digits of the package's SHA-256. A publication
     that nests by another checksum is refused, since the inventory carries
     only SHA-256.
3. **Finding the distribution.** The importer uses a distribution of the
   repository itself, or else one that serves one of its publications. The
   inventory is the latest version, so a distribution serving an older
   publication fails the download. Other bytes are never copied silently.
4. **Python.** A Python repository maps to a hosted PyPI repository. Each
   distribution is named `packages/PROJECT/VERSION/FILE` from Pulp's
   content API, as Nexus names them. It publishes through the same upload
   path as Nexus-migrated distributions, downloaded from the distribution
   by file name.
5. **Containers.** A container repository maps to a hosted OCI repository.
   The image name is the base path of the distribution that serves it,
   which is the name clients pull. The inventory lists the latest version's
   manifests, tags and blobs as the Docker importer names them:
   `v2/IMAGE/manifests/DIGEST`, `v2/IMAGE/manifests/TAG` and
   `v2/-/blobs/DIGEST`. The existing Docker planner and copier then apply:
   - manifests are copied by digest, children and blobs included, and each
     digest is verified;
   - each tag is then set, unless cratectl already points it elsewhere,
     which is reported as a conflict.
   Pulp's registry authenticates with tokens. The importer answers a Bearer
   challenge by requesting a token with the source credentials, and only
   from a realm on the source's own scheme and host. It follows the
   redirects Pulp answers blob reads with. Credentials go only to the
   source's host, at most three hops are followed, and the bytes are
   digest-checked. A Pulp source name may contain slashes, since Pulp names
   a pushed repository by its image path.

## Consequences

Pulp RPM, Python and container content migrates with digest verification.
Stock dnf, pip and oras consume it from cratectl. The existing plan, sync,
verify, cutover and rollback steps apply unchanged.

Other Pulp plugins (Debian, Ansible, Maven, npm, gems and others) still need
their own mappings. Packages whose names cannot form a canonical cratectl
location are reported as unsupported.

## Evidence

`TestPulpMigrationOfRPMAndPythonWithRealPulp` migrates three Pulp sources
into cratectl:

- two stock-built RPMs from an autopublished repository;
- one RPM from a repository published by hand with the flat layout and
  served through that publication;
- a wheel.

It checks the plan, the sync, verification, the exact bytes and the
repodata. Stock dnf 4.20 in the Pulp container installs a migrated package
over HTTPS, stock pip downloads the migrated wheel, and a second sync
copies nothing.

The journey fails without either piece of the decision:

- without the publication-served lookup: "no distribution to download
  from";
- with the layout ignored: the flat package's download answers 404.

`TestPulpMigrationOfContainersWithStockORAS` covers containers:

- stock oras pushes an image under two tags into a Pulp whose registry
  requires tokens;
- the plan copies its manifest and both tags, with the two blobs they name;
- stock oras pulls the same digest and bytes from cratectl;
- a tag pushed later is the only thing the next sync copies, and a repeated
  sync copies nothing.

Before redirects were followed, the sync failed on the first blob, which
Pulp's registry answered with 302. Unit tests check that a realm on
another host never receives the credentials.
