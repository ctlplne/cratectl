# RPM repositories

Hosted and group repositories serve dnf and yum (ADR 0124).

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
