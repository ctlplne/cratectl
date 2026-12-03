# Terraform and OpenTofu module registries

A hosted repository with `format: terraform` is a module registry. Stock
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

## Limits

Hosted modules only. Provider registries, proxies, groups and replication
are not implemented. HashiCorp Terraform uses the same protocol but has not
been tested against this registry.
