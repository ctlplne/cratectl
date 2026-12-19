# Ansible collection repositories

A hosted repository with `format: ansible` serves Ansible collections to the
stock `ansible-galaxy` client at `/ansible/REPOSITORY/`.

```json
{"name": "playbooks", "format": "ansible", "mode": "hosted", "require_review": false}
```

## Configure the client

Put the server in a private `ansible.cfg`:

```ini
[galaxy]
server_list = cratectl

[galaxy_server.cratectl]
url = https://cratectl.example.test/ansible/playbooks/
token = TOKEN
```

The client sends the token as `Authorization: Token TOKEN`. Keep the file
private, or set `ANSIBLE_GALAXY_SERVER_CRATECTL_TOKEN` instead.

## Publish

Use a writer token:

```bash
ansible-galaxy collection build
ansible-galaxy collection publish demo-words-1.0.0.tar.gz
```

## Install and download

Use a reader token:

```bash
ansible-galaxy collection install demo.greeter
ansible-galaxy collection install 'demo.words:==1.0.0'
ansible-galaxy collection download demo.words:1.0.0
```

Dependencies resolve against the same repository.

## Behaviour

- cratectl never runs collection content. It checks that `FILES.json`
  matches `MANIFEST.json`, lists every member, and gives each file's
  SHA-256. Members must be files, directories or contained relative
  symlinks.
- A version never changes. Publishing identical bytes again succeeds.
  Different bytes for a published version are refused (409); tampered or
  unbuilt artifacts are refused (422); a wrong `sha256` field gets 400.
- Approve, deny, delete and restore versions with the decision and lifecycle
  APIs at paths like `collections/demo-words-1.0.0.tar.gz`. Withdrawn
  versions disappear from resolution.
- Limits: 128 MiB per artifact, 512 MiB expanded, 20,000 members, 4 MiB
  manifests, 100 dependencies, and the native version limit of versions per
  collection.
- Deprecation is not implemented.

## Roles

Hosted repositories also serve roles to `ansible-galaxy role install`, with
the same client configuration. Publish a role archive with a writer's token:

```bash
curl --fail-with-body -X PUT -H "Authorization: Bearer $TOKEN" \
  --data-binary @base-1.0.0.tar.gz \
  https://cratectl.example/ansible/playbooks/roles/demo/base/1.0.0.tar.gz
```

Then install it, or a role that depends on it:

```bash
ansible-galaxy role install demo.base
```

```bash
ansible-galaxy role install demo.base,1.0.0
```

- The archive is a gzip tar holding `meta/main.yml` at its root or under one
  top-level directory, as `git archive --prefix` and GitHub produce. Only
  regular files, directories and relative links inside the role are
  accepted; other archives are refused (400). A published version never
  changes (409 for other bytes).
- The client downloads without its token, so each version's download URL is
  a grant for the caller that expires after ten minutes. Clustered nodes
  share it through the same `--pagination-key-file` (see
  [Clustered serving](cluster.md)).
- Approve, deny, delete and restore role versions at paths like
  `roles/demo/base/1.0.0.tar.gz`. Retention keeps each role's newest
  versions separately from a collection of the same name.
- Groups and proxies do not serve roles. Role import from GitHub is not
  offered: cratectl never fetches the repository.

## Signatures

Sign each version's `MANIFEST.json` with your own key and publish the key
and the signatures with an administrator token; cratectl verifies them and
never signs:

```bash
tar -xzOf demo-words-1.0.0.tar.gz MANIFEST.json > MANIFEST.json
gpg --armor --detach-sign --output MANIFEST.json.asc MANIFEST.json
curl --fail --header @/private/admin.header --upload-file signing-key.asc \
  https://cratectl.example.test/ansible/playbooks/cratectl/signing-key.asc
curl --fail --header @/private/admin.header --upload-file MANIFEST.json.asc \
  https://cratectl.example.test/ansible/playbooks/cratectl/signatures/demo-words-1.0.0.tar.gz.asc
```

Consumers verify with their own keyring:

```bash
ansible-galaxy collection install demo.words:==1.0.0 --keyring keyring.kbx --required-valid-signature-count 1
```

`+1` makes an unsigned version fail instead of installing unverified. A
signature is listed only while it verifies against the version's current
archive and the published key; deny or delete it to withdraw it.

`ansible-galaxy` caches each version's detail, signatures included, for a
day, and refreshes it only when it expires: a client that read a detail
before its signature was withdrawn keeps verifying with it until then. Run
installs that must see a withdrawal at once with `--clear-response-cache` or
`--no-cache`.

## Proxy a Galaxy v3 source

A repository with `mode: proxy` reads collections from a Galaxy v3 API. Set
the upstream URL to the API root that holds `v3/collections/`. The proxy is
read-only. Configure `ansible-galaxy` with the proxy URL exactly as for a
hosted repository.

```json
{"name": "galaxy-upstream", "format": "ansible", "mode": "proxy",
 "settings": {"upstream": {"url": "https://galaxy.example.test/api/",
   "networks": ["203.0.113.0/24"], "credential_ref": "galaxy-origin"},
  "cache": {"fresh_seconds": 600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

- The proxy reads a collection's version list page by page, with its own
  `limit` and `offset`. It does not follow the source's pagination links.
- It fetches a version's detail only when a client asks for that version.
  The detail gives the artifact's SHA-256, size, download URL and
  dependencies.
- A detail is used only if its download URL is inside the upstream URL or a
  configured download source. Otherwise the version is not usable. It is
  also hidden from the version list for the failure retry window.
- The proxy returns each download as `sha256/DIGEST/NS-NAME-VERSION.tar.gz`
  in the proxy. On first download it fetches the artifact. The bytes must
  match the advertised digest and size. The artifact's manifest must name
  the same collection, version and dependencies as the detail.
- Deny or review versions by the pinned path and its digest. Cached versions
  are still served when the upstream is down, also after a restart.
- The source's collection signatures are passed through unverified, so
  `--keyring` with `--required-valid-signature-count` works through the
  proxy as it does against the source.
- The upstream credential is sent as `Authorization: Bearer` by default.
  For a Galaxy NG or Automation Hub source, which accepts only
  `Authorization: Token`, set `authentication` to `token` on the upstream
  (or download source) and on the operator's private credential binding.
  The client still uses its cratectl token. See ADR 0095.

### Proxy galaxy.ansible.com

Ansible Galaxy redirects its v3 listings to its distribution's path, and
each artifact to a signed URL on its content path and then to object
storage. Configure both as download sources that allow signed queries:

```json
{"name": "galaxy-public", "format": "ansible", "mode": "proxy",
 "settings": {"upstream": {"url": "https://galaxy.ansible.com/api/",
   "networks": ["0.0.0.0/0", "::/0"]},
  "download_sources": [
   {"url": "https://galaxy.ansible.com/api/pulp/content/published/",
    "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true},
   {"url": "https://ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com/artifact/",
    "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}],
  "cache": {"fresh_seconds": 3600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

- Narrow `networks` to the addresses your egress policy allows.
- Listing redirects are followed only inside the upstream URL and only with
  the proxy's own `limit` and `offset`.
- If Galaxy moves its storage to another host, artifact downloads fail
  with `502` until you add that host as a download source.
- Hosted replicas can pull the collections a proxy has cached, never its
  listings (ADR 0197; see [replication](replication.md)).

## Group Ansible repositories

A repository with `mode: group` gives clients one URL over ordered hosted
and proxy Ansible repositories. It is read-only.

```json
{"name": "galaxy-all", "format": "ansible", "mode": "group",
 "settings": {"members": ["galaxy-team", "galaxy-shared"],
  "namespace_owners": {"demo/words/": "galaxy-shared", "vendor/": "galaxy-team"}}}
```

- Each collection belongs to one member: its entry in `namespace_owners`
  (`NAMESPACE/NAME/` or a whole `NAMESPACE/`), or else the first member that
  holds any version of it. Only that member's versions are listed, so a lower
  member cannot add or replace versions of the collection.
- A denied or deleted owner version is not replaced by another member's
  version.
- Each version's download URL in the group is
  `sha256/DIGEST/NS-NAME-VERSION.tar.gz`, pinned to the owner's digest.
- Readers need access to the group and to the owning member. Review on the
  group or the owner applies.
- Proxy members answer only for collections no hosted member owns, so a
  public collection never replaces a private one of the same name, wherever
  the proxy sits in `members`. Such a collection comes from the first proxy
  member whose source lists it; if that proxy's source cannot be read, the
  request fails rather than trying the next one. Pin a namespace to a hosted
  member with `namespace_owners` to keep it off every proxy. See ADR 0096.
