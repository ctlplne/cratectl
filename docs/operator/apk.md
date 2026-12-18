# Alpine (APK) repositories

Hosted, group and proxy repositories serve apk (ADR 0127).
A group's members must be hosted repositories; a proxy is refused as a member.

## Publish packages

Upload each abuild package under its architecture. Packages whose architecture is `noarch` go under `noarch/`.

```bash
curl --fail --header @/private/path/writer.header --upload-file hello-2.0-r1.apk \
  https://REGISTRY/apk/REPOSITORY/noarch/hello-2.0-r1.apk
```

## Sign each architecture's index

```bash
curl --fail --header @/private/path/admin.header -o APKINDEX.tar.gz \
  https://REGISTRY/apk/REPOSITORY/x86_64/APKINDEX.unsigned.tar.gz
abuild-sign -k KEYNAME.rsa APKINDEX.tar.gz
curl --fail --header @/private/path/admin.header --upload-file APKINDEX.tar.gz \
  https://REGISTRY/apk/REPOSITORY/x86_64/APKINDEX.tar.gz
```

cratectl serves the signed index only while it matches the live index. After any publication, denial or retirement, `APKINDEX.tar.gz` returns 409 until you sign the new index.

## Consume

Add `https://token:READER_TOKEN@REGISTRY/apk/REPOSITORY` to `/etc/apk/repositories`, and copy your public signing key into `/etc/apk/keys/`.

## Proxy

A proxy repository names an upstream repository base URL in `settings.upstream`, for example a mirror's `.../v3.23/main/` directory. Trust the upstream's signing keys in `/etc/apk/keys/`, because the proxy serves its indexes unchanged. A package is cached only when its control checksum matches the cached index. A denied package stays listed, but its download is refused.
