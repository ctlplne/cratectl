# Terraform and OpenTofu module and provider registries

A hosted repository with `format: terraform` is a module and provider
registry. Stock
OpenTofu (`tofu`, verified with 1.12.6) discovers it at `/.well-known/terraform.json` and
install modules addressed as `HOST/REPOSITORY__NAMESPACE/NAME/SYSTEM`.
Configuration is never parsed or evaluated by the registry.

```json
{"name": "infra", "format": "terraform", "mode": "hosted", "require_review": true}
```

## Configure clients

Put a reader token in the CLI configuration (`~/.terraformrc` or the file
named by `TF_CLI_CONFIG_FILE`), readable only by its owner:

```hcl
credentials "cratectl.example.test" {
  token = "READER_TOKEN"
}
```

```hcl
module "network" {
  source  = "cratectl.example.test/infra__example/network/aws"
  version = "~> 1.0"
}
```

`tofu init` lists versions, asks for a download location and fetches the
archive from a five-minute grant URL. The grant is bound to the requesting
credential and the exact archive, and is checked again when used: revoking
the token, denying the digest or deleting the version stops it.

Give every replica the same `pagination_key_file` so a grant issued by one
replica can be redeemed at another.

## Publish

Package the module as a `.tar.gz` with its `.tf` or `.tf.json` files at the
archive root, then upload it with a writer token:

```sh
tar -czf module.tar.gz -C network .
curl --fail -X PUT -H "Authorization: Bearer $(cat /private/path/writer.token)" \
  --data-binary @module.tar.gz \
  https://cratectl.example.test/terraform/infra/v1/modules/example/network/aws/1.2.0
```

A version is immutable: the same bytes are accepted again, different bytes
return `409`, and a deleted version cannot be published again until it is
restored. Archives are limited to 64 MiB (256 MiB expanded, 20,000 members).
Links, escaping or case-colliding names and archives without root
configuration are refused with `422`.

## Review, search and lifecycle

Versions appear at `modules/NAMESPACE/NAME/SYSTEM/VERSION.tar.gz` in the
Packages view. Under required review, a version is listed and downloadable
only after its exact digest is allowed. A denied or deleted version
disappears from version lists, downloads and outstanding grants.
`GET /terraform/REPOSITORY/v1/modules/search?q=TEXT` lists the newest current
version of each matching module.

## Providers

Provider namespaces may contain only letters, digits and single dashes, so a
repository's name is its provider namespace. A repository named `infra` serves
providers as `HOST/infra/TYPE`:

```hcl
terraform {
  required_providers {
    widget = {
      source  = "cratectl.example.test/infra/widget"
      version = "~> 1.0"
    }
  }
}
```

The same `credentials` block authorizes `tofu init`. OpenTofu downloads each
platform zip, `SHA256SUMS` and its signature from five-minute grant URLs, and
installs the version only if the signature verifies with the publisher key
the registry returns. The lock file records the zip digests.

Publish a release as an uncompressed tar of these files, named as in a
HashiCorp provider release:

- `terraform-provider-TYPE_VERSION_OS_ARCH.zip` for each platform;
- `terraform-provider-TYPE_VERSION_SHA256SUMS`, listing those zips (and
  optionally the manifest);
- `terraform-provider-TYPE_VERSION_SHA256SUMS.sig`, the publisher's binary
  detached signature over `SHA256SUMS`;
- `terraform-provider-TYPE_VERSION_manifest.json`, for example
  `{"version":1,"metadata":{"protocol_versions":["6.0"]}}`;
- `signing-key.asc`, the publisher's ASCII-armored public key.

```sh
tar -cf release.tar terraform-provider-widget_1.2.0_* signing-key.asc
curl --fail -X PUT -H "Authorization: Bearer $(cat /private/path/writer.token)" \
  --data-binary @release.tar \
  https://cratectl.example.test/terraform/infra/v1/providers/infra/widget/1.2.0
```

cratectl verifies the signature before anything is stored. It accepts RSA or
Ed25519 keys, or a signing subkey, with SHA-2 digests. It never signs; sign
releases with your own key or signing service. A release is refused with
`422` in any of these cases:

- the signature does not verify;
- a zip is missing from `SHA256SUMS` or differs from it;
- a zip holds anything but regular files with contained names, or lacks the
  `terraform-provider-TYPE` executable.

A version never changes. The bundle is limited to 1 GiB, each zip to 512 MiB.

Each file is its own artifact under `providers/REPOSITORY/TYPE/VERSION/`.
Denying or deleting a platform zip withdraws that platform. Denying or
deleting `SHA256SUMS`, the signature, the key or the manifest withdraws the
whole version, including grants already issued. Under required review, every
file of a version must be allowed before it is offered.

## Groups

A group gives clients one registry address over Terraform repositories in
order (ADR 0100):

```json
{"name": "infra-all", "format": "terraform", "mode": "group", "access": "tenant",
 "settings": {"members": ["infra-team", "infra-shared"],
              "namespace_owners": {"modules/example/network/aws/": "infra-shared", "providers/widget/": "infra-shared"}}}
```

- Module sources are `HOST/infra-all__NAMESPACE/NAME/SYSTEM`. A module
  belongs to its explicit owner, or else to the first member holding any
  version of it.
- A group is its own provider namespace: providers are
  `HOST/infra-all/TYPE`. A type belongs to its explicit owner, or else to the
  first member holding any file of it in that member's namespace; the group
  serves that member's versions and signing key.
- A denied, unreviewed or deleted owner version keeps the module or type, so
  it disappears rather than falling through to another member. Download
  grants are checked again against the owner when redeemed.
- The group's and the owner's review policy apply, and readers need access
  to the group and the owning member. Publication answers `405`.
- Members may also be proxies. A proxy member serves only modules and
  provider types that no hosted member holds, whatever the order, so a
  public registry cannot shadow a private module. A provider through a proxy
  member keeps the proxy's namespace in its files, and a lock file records
  the remote's hashes. Under `require_review` the group offers only versions
  allowed in the proxy. Search covers hosted members only. A module or type
  pinned to a hosted member with `namespace_owners` never comes from a
  proxy.

## Proxies

A proxy serves a remote registry's modules and one remote provider namespace
(ADR 0102):

```json
{"name": "hashicorp", "format": "terraform", "mode": "proxy", "access": "tenant",
 "settings": {"upstream": {"url": "https://registry.example/", "networks": ["198.51.100.0/24"]},
              "cache": {"fresh_seconds": 300, "stale_seconds": 86400, "negative_seconds": 30}}}
```

- Module sources are `HOST/hashicorp__NAMESPACE/NAME/SYSTEM` for the remote's
  `NAMESPACE/NAME/SYSTEM`. Provider sources are `HOST/hashicorp/TYPE` for the
  remote's `hashicorp/TYPE`: the proxy's name is the remote namespace.
- The remote's service discovery must place its module and provider APIs
  inside the upstream URL. Module archives must be plain `.tar.gz` or `.tgz`
  URLs there, or git locations on a module git archive host (below). Other
  go-getter locations fail with `upstream_terraform_location_unsupported`.
  Provider downloads must lie inside the upstream URL too.
- A module version is cached only after its archive passes the publication
  rules. A provider version is cached only after its `SHA256SUMS` verifies
  with a key the remote serves, and each zip only at the digest
  `SHA256SUMS` lists. Clients verify the signature again.
- Cached versions never change and are not fetched again. A version that
  failed verification is not listed until a later download request fills it.
- Denial, deletion and review apply as in a hosted repository; under review
  a download request fills a version so it can be assessed, and it is listed
  once its files are allowed. Search lists cached modules.
- Version lists are served from cache within the stale window while the
  remote is down. Publication answers `405`. A proxy may be a group member.

### Modules kept in git

Public registries answer most modules with a git location, such as
`git::https://github.com/cloudposse/terraform-null-label?ref=COMMIT`. List
the git hosts whose archives the proxy may cache in `module_git_archives`,
and their hosts in `download_sources` (ADR 0210):

```json
{"name": "public", "format": "terraform", "mode": "proxy", "access": "tenant",
 "settings": {"upstream": {"url": "https://registry.terraform.io/", "networks": ["0.0.0.0/0", "::/0"]},
              "download_sources": [{"url": "https://github.com/", "networks": ["0.0.0.0/0", "::/0"]},
                                   {"url": "https://codeload.github.com/", "networks": ["0.0.0.0/0", "::/0"]}],
              "module_git_archives": ["https://github.com/"]}}
```

- A host must have GitHub's archive layout. The proxy fetches its archive of
  the ref instead of cloning: `/archive/COMMIT.tar.gz` for a full commit ID,
  and `/archive/refs/tags/REF.tar.gz` for any other ref. A branch is never
  followed.
- Each prefix is a lowercase https URL ending in `/`, inside the upstream or
  a download source. A prefix such as `https://github.com/acme/` admits only
  that owner's repositories.
- The archive's single top directory, or the `//DIR` the location names
  inside it, must hold the module's `.tf` files. Clients receive the
  archive with that directory in the download location, so they need no
  git.
- Submodules, LFS objects and other git hosting layouts are not supported.

## Provider network mirrors

A hosted or proxy repository also serves its providers by the provider
network mirror protocol (ADR 0193), so clients install them without
changing provider sources. Network mirrors must be HTTPS:

```hcl
provider_installation {
  network_mirror {
    url = "https://cratectl.example.test/terraform/hashicorp/mirror/"
  }
}
credentials "cratectl.example.test" {
  token = "..."
}
```

A configuration's `registry.terraform.io/hashicorp/aws` then installs from
the `hashicorp` proxy: the repository serves its own namespace, whatever
registry host the source names. Each version lists every platform with its
archive's `zh:` hash from the release's verified `SHA256SUMS`, and the
archive location is a five-minute grant, as registry downloads are. A proxy
fills an archive when a client fetches it. Denied, deleted and unreviewed
archives are not listed, and groups do not serve mirrors.

## Release promotion

A release can carry module versions and provider versions from a hosted
build registry to a stage ([Releases](releases.md)). Naming any file of a
provider version, such as its `SHA256SUMS`, records the whole version.
Promotion records the same bytes at the stage under the stage's own
namespace (ADR 0179), so clients of `prod` install a provider released from
`builds` as `HOST/prod/TYPE`, and modules as `HOST/prod__NAMESPACE/NAME/SYSTEM`.

## Limits

Hosted modules and providers, groups of hosted and proxy members, proxies of
one remote registry upstream, and replication (ADR 0109). Provider network
mirrors and VCS module sources are not implemented. Stock OpenTofu 1.13.9
and HashiCorp Terraform 1.17.2 are tested against this registry.
