# Skills repositories

Skills repositories hold agent skills: folders whose `SKILL.md` carries YAML
frontmatter. Each cratectl Skills repository is a registry that the
ClawHub CLI (`clawhub`) uses directly (ADR 0158). Hosted, proxy and group
repositories are supported.

## Client setup

```sh
export CLAWHUB_REGISTRY=https://cratectl.example/skills/team-skills
clawhub login --token "$CRATECTL_TOKEN" --no-browser
clawhub search weather
clawhub install weather
clawhub update weather
```

The token is an ordinary cratectl token:
- readers install, update, search and inspect;
- writers also publish;
- the owner or an administrator deletes and restores.

Use `--registry` instead of the environment variable to address one
repository per command. Node.js must trust cratectl's certificate; for a
private CA, set `NODE_EXTRA_CA_CERTS`.

## Publishing

```sh
clawhub skill publish ./weather --slug weather --name Weather --version 1.0.0 --changelog "First release"
```

- A skill needs exactly one `SKILL.md` at its root.
- It may hold 1 to 1000 files of at most 20 MiB each and 50 MiB in all.
- cratectl stores every version as one deterministic ZIP. The client's
  default `--tags latest` makes the new version the latest.
- The first publisher owns the slug. Only that actor or an administrator
  publishes further versions.
- Versions are immutable.
- Nothing in a skill is executed by cratectl.

## Lifecycle

- `clawhub delete SLUG [--version V] --yes` retires one version or the
  whole skill, and `clawhub undelete` restores it. Both are recorded as
  lifecycle changes.
- Policy denial and review hide versions from listings and refuse their
  download. `latest` falls back to the newest remaining version.
- Retention policies treat each version as one unit per slug.

## Proxies

A proxy serves a remote ClawHub-compatible registry, such as another
cratectl Skills repository, a private ClawHub or the public
`https://clawhub.ai/`. Set its upstream URL to the registry base, and its
credential reference to a token the remote accepts as a Bearer token.

clawhub.ai marks each version download `private, no-store`. To cache those
downloads, set `"allow_no_store": true` in the proxy's cache settings.
Otherwise the proxy refuses to store them. Some public slugs are shared by
several publishers, and clawhub.ai refuses those without an owner handle.

A remote may redirect version downloads, for example to signed object
storage. Add that host as a download source, with `"allow_signed_query":
true` for signed URLs; the proxy follows the redirect only there and sends it
no credential of the remote's:

```json
"download_sources": [{"url": "https://storage.example.test/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}]
```

- Each skill's catalog follows the cache policy, and `latest` follows the
  remote.
- Each version's ZIP is fetched once, inspected, and checked against the
  fingerprint or file digests the remote states. Once cached, it never
  changes.
- Denying or deleting a cached version withdraws it locally.
- Search covers skills already fetched through the proxy.
- Proxies are read-only.

## Groups and replication

- A group lists hosted members and, optionally, proxy members. Each slug
  comes from the first hosted member that holds any version of it, so a
  later member never replaces it. Proxy members answer, in member order,
  only for slugs that no hosted member holds, so a public registry cannot
  shadow a private skill. A slug pinned to a member with a namespace owner
  such as `{"weather/": "skills-local"}` comes only from that member, and a
  slug pinned to a hosted member is never served or listed from a proxy.
  Groups are read-only.
- Replication copies versions to replicas, which recompute each version's
  file list and fingerprint from the ZIP.
