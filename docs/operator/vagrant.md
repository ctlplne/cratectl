# Vagrant box repositories

Hosted, group and proxy repositories serve `vagrant box add` (ADR 0129).
A group's members must be hosted repositories; a proxy is refused as a member.

## Publish

```bash
curl --fail --header @/private/path/writer.header --upload-file package.box \
  https://REGISTRY/vagrant/REPOSITORY/acme/base/1.2.0/virtualbox.box
```

The box's top-level `metadata.json` must name the provider in the path.

## Consume

```bash
export VAGRANT_SERVER_URL=https://REGISTRY
export VAGRANT_CLOUD_TOKEN="$(cat /private/path/reader.token)"
vagrant box add --cacert /private/path/ca.crt https://REGISTRY/vagrant/REPOSITORY/acme/base
```

Vagrant prints a notice that it is sending the token to a custom server. That is expected.

## Proxy

A proxy repository names an upstream catalog root in `settings.upstream`. Add each storage host that serves box files to `settings.download_sources`. Only providers with a SHA-256 checksum are offered, and box bytes must match that checksum.
