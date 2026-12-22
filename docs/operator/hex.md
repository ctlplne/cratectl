# Hex repositories

A hosted Hex repository serves a registry you build and sign (ADR 0145).

## Publish

```bash
openssl genrsa -out private_key.pem 2048        # keep this private
mkdir -p public/tarballs && cp greeter-0.1.0.tar public/tarballs/   # from mix hex.build
mix hex.registry build public --name=acme --private-key=private_key.pem
```

Upload `public_key` as a tenant administrator, then, as a writer, each
tarball, `packages/*`, `versions` and `names` to
`https://REGISTRY/hex/REPO/<same path>` with PUT. cratectl refuses:

- files that are not signed by the uploaded key;
- packages whose tarballs are missing or differ;
- indexes that list packages or releases it does not hold.

Rebuild and re-upload `packages/NAME`, `versions` and `names` after adding
tarballs.

## Consume

```bash
mix hex.repo add acme https://REGISTRY/hex/REPO --public-key public/public_key --auth-key READER_TOKEN
```

The name given to `mix hex.repo add` must be the `--name` the registry was
built with: it is signed into the registry, and mix refuses another one.

Depend with `{:greeter, "~> 0.1", repo: "acme"}`. Replacing `public_key`
withholds files signed with the old key until you rebuild and republish.

## Proxy hex.pm

Create a proxy with `"upstream": {"url": "https://repo.hex.pm/"}` and
`"hex_public_key"` set to hex.pm's registry public key, obtained from Hex's
documentation and verified independently. cratectl admits only registry
files that key verifies, and tarballs whose SHA-256 the verified package
lists. Point mix at the proxy with the same key:

```bash
mix hex.repo set hexpm --url https://REGISTRY/hex/hexpm-proxy --public-key hexpm.pem --auth-key READER_TOKEN --no-oauth-exchange
```

Keep `--no-oauth-exchange`. For the `hexpm` repository, Hex 2.8 and later
otherwise send the auth key to hex.pm, to exchange it for an OAuth token.

Pinning `--public-key` makes mix verify the registry's RSA signatures and
origin with that key, not Hex.pm's key lists. Hex fetches the key lists
without the repository's credentials, and cratectl authenticates every read.
The proxy still serves the key lists to authenticated clients, and relays the
signed `x-hex-freshness` header of each registry record.

When cratectl's certificate is issued by a private CA, give mix the CA bundle
with `HEX_CACERTS_PATH=/path/to/ca.pem`.

## Groups

Members of a group must be signed with one key. Build a registry over all
members' tarballs with that key, then, as the group's administrator, upload
`public_key`, `versions` and `names` to `https://REGISTRY/hex/GROUP/`. mix
reads packages and tarballs from the first member holding them. Members must
be hosted repositories; a proxy is refused as a member.
