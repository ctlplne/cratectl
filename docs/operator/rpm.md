# RPM repositories

Hosted, group and proxy repositories serve dnf and yum (ADR 0124).

## Publish

Sign packages with your own key (`rpmsign --addsign`). Then upload each package to its canonical location:

```bash
curl --fail --header @/private/path/writer.header --upload-file cratectl-hello-2.1-3.noarch.rpm \
  https://REGISTRY/rpm/REPOSITORY/Packages/c/cratectl-hello-2.1-3.noarch.rpm
```

A location that differs from the package header is refused (`rpm_coordinate_mismatch`). Source RPMs are not served.

## Consume

```ini
[cratectl-REPOSITORY]
name=cratectl REPOSITORY
baseurl=https://REGISTRY/rpm/REPOSITORY/
sslcacert=/private/path/ca.crt
username=token
password=READER_TOKEN
gpgcheck=1
gpgkey=file:///private/path/package-signing-key.asc
```

Repodata reflects current decisions, review and lifecycle. Denied, unreviewed and retired packages are absent.

A group lists each package location once, from its first member that holds it.

## Proxy

A proxy repository names an upstream repository base URL in `settings.upstream`, for example a distribution mirror's `.../os/` directory.

- `repomd.xml` follows the cache policy.
- A data file is cached only when it matches the SHA-256 that `repomd.xml` names for it.
- Packages are cached on first download.
- A denied or unreviewed package stays listed in the upstream repodata, but its download is refused.
