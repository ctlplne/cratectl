# 0193: Serve provider network mirrors

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL and the
Linux builds of stock OpenTofu 1.13.9 and Terraform 1.17.2 in a container.
No native Linux replay yet.

## Problem

Terraform and OpenTofu install providers from their source registry unless
the CLI configuration names a provider network mirror. Organizations that
must not reach public registries configure a mirror for every provider, and
keep source addresses such as `registry.terraform.io/hashicorp/aws`
unchanged. A cratectl Terraform proxy answered only the registry protocol,
so it could serve those configurations only after their sources were
rewritten.

## Decision

1. **Protocol.** A hosted or proxy Terraform repository answers the provider
   network mirror protocol at `/terraform/REPOSITORY/mirror/`:
   `HOST/NAMESPACE/TYPE/index.json` lists versions, and
   `HOST/NAMESPACE/TYPE/VERSION.json` lists each platform's archive and its
   `zh:` hash. The namespace must be the repository's name, as for the
   registry protocol. The host is not interpreted: the repository serves its
   namespace whichever registry the configuration names.
2. **Verified hashes.** A version's hashes come from its `SHA256SUMS`. A
   proxy fills the sums, signature and key first, as a registry download
   does, so the sums verified against the publisher's signature.
3. **Archives.** Clients fetch archives without the mirror's credentials, so
   each archive URL is a five-minute grant, relative to the version document
   so it resolves against the host the client used. The grant is sealed to
   the caller's credential, the repository, the platform and the archive's
   digest. Redeeming it fills a proxy's archive as a download does, then
   serves the archive under current policy only if it has that digest.
4. **Listing.** Versions and platforms are listed as the registry protocol
   lists them, so denied, deleted and unreviewed archives are withdrawn.
   Groups do not serve mirrors.

## Consequences

Clients install providers through cratectl with their source addresses
unchanged. OpenTofu records the mirror's `zh:` hash in its lock file;
Terraform records the `h1:` hash it computes after the archive matched.
Network mirrors require HTTPS, so on macOS the journey runs the clients'
Linux builds in a container, where they trust the test CA.
