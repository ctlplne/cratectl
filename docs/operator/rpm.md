# RPM repositories

Hosted, group and proxy repositories serve dnf and yum (ADR 0124).
A group's members must be hosted repositories; a proxy is refused as a member.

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

## Signed repository metadata

cratectl never signs. To let dnf check repository metadata with
`repo_gpgcheck=1`, a repository administrator publishes the customer's public
key once, then signs the live `repomd.xml` with the customer's own key:

```bash
curl --header @admin.header --upload-file signing-key.asc https://REGISTRY/rpm/REPOSITORY/repodata/repomd.xml.key
curl --header @admin.header --output repomd.xml https://REGISTRY/rpm/REPOSITORY/repodata/repomd.xml
gpg --armor --detach-sign --local-user SIGNER repomd.xml
curl --header @admin.header --upload-file repomd.xml.asc https://REGISTRY/rpm/REPOSITORY/repodata/repomd.xml.asc
```

cratectl accepts the signature only if it verifies the live `repomd.xml` with
the published key, and serves it only while that `repomd.xml` is still live.
Any publication, decision, review or lifecycle change that alters the
repodata withdraws the signature, so dnf with `repo_gpgcheck=1` refuses the
repository until it is signed again. Groups are signed the same way, with
their own key and signature. A replica serves the source's key and signature
while it holds the same packages, since it then renders the same
`repomd.xml`. Add `repo_gpgcheck=1` and the key to the client:

```ini
repo_gpgcheck=1
gpgkey=file:///private/path/package-signing-key.asc file:///private/path/repodata-signing-key.asc
```

## Proxy

A proxy repository names an upstream repository base URL in `settings.upstream`, for example a distribution mirror's `.../os/` directory.

- `repomd.xml` follows the cache policy.
- A data file is cached only when it matches the SHA-256 that `repomd.xml` names for it.
- Packages are cached on first download.
- A denied or unreviewed package stays listed in the upstream repodata, but its download is refused.
- A file the proxy has not cached is answered only once the proxy has
  fetched and verified all of it. dnf abandons a transfer that receives
  fewer than `minrate` bytes a second for `timeout` seconds (1000 bytes
  and 30 seconds by default). An abandoned request currently cancels the
  fill (DEFECT.0208), and dnf's retries then fail too. With a slow remote
  and large metadata, such as Fedora's 35 MB `primary.xml.zck`, raise
  `timeout` in the `.repo` file above the time the remote takes to send its
  largest metadata file. Alternatively, fetch the metadata through the
  proxy once before clients use it.
