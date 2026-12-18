# opkg feeds

Hosted, group and proxy feeds serve opkg (ADR 0128).
A group's members must be hosted repositories; a proxy is refused as a member.

## Publish and sign

```bash
curl --fail --header @/private/path/writer.header --upload-file hello_2.0-r1_all.ipk \
  https://REGISTRY/opkg/FEED/hello_2.0-r1_all.ipk
curl --fail --header @/private/path/admin.header -o Packages https://REGISTRY/opkg/FEED/Packages
usign -S -m Packages -s KEY.sec -x Packages.sig
curl --fail --header @/private/path/admin.header --upload-file Packages.sig https://REGISTRY/opkg/FEED/Packages.sig
```

After any publication, denial or retirement, `Packages.sig` returns 409 until you sign the new `Packages`.

## Consume

```text
# /etc/opkg/customfeeds.conf
src/gz cratectl_feed https://token:READER_TOKEN@REGISTRY/opkg/FEED
```

Add your public key with `opkg-key add KEY.pub`, and keep `option check_signature` enabled.

## Proxy

A proxy feed names an upstream feed base URL in `settings.upstream`. It serves the upstream index and signature unchanged, so trust the upstream's key. Packages are cached only when they match the SHA256sum the index lists.
