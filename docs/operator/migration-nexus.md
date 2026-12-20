# Migrating from Nexus Repository

`cratectl migrate-nexus` moves hosted raw, Maven, npm, PyPI and Docker
repositories from Nexus Repository into existing cratectl hosted
repositories through Nexus's public REST API (ADR 0157). Create the target repositories first, then map each source to its
target with `--map SOURCE=TARGET`. Every command takes:

```sh
cratectl migrate-nexus COMMAND --source https://nexus.example.test --source-user migrator \
  --source-password-file /private/nexus.password --config /private/admin-client.json \
  --state /private/migration-state --map raw-docs=docs --map maven-releases=libs
```

`--state` is an owner-private directory (mode 0700) holding the plan,
checkpoint and reports.

1. `plan` inventories the source version, every repository, the mapped
   repositories' assets with SHA-256 and size, roles and users, and the
   targets' current contents. It writes `plan.json` with per-asset actions
   (copy, skip when identical bytes are present, conflict when different
   bytes are present), capacity, unsupported items and the cutover and
   recovery procedure. It changes nothing.
2. `sync` copies every planned asset, verifying size and SHA-256 against the
   inventory and publishing with the expected digest so cratectl verifies it
   again. Each completed asset is recorded in `checkpoint.json`; an
   interrupted sync resumes where it stopped. Running `sync` again copies
   only new assets. Conflicts are never overwritten.
3. `verify` compares the complete source inventory with the targets and
   reports missing or different assets.
4. `cutover --authorize-source-change` requires a complete verification, then
   sets the mapped source repositories' write policy to DENY, recording the
   previous policies. Run a final `sync` and `verify`, then move clients.
5. `rollback --authorize-source-change` restores the recorded write policies.
   The cratectl copies remain.

The source is changed only by `cutover` and `rollback`. Proxy and group
repositories are recreated in cratectl, not copied. Formats other than raw,
Maven, npm, PyPI and Docker are reported as unsupported.

### npm and PyPI

npm tarballs and Python distributions are published through cratectl's own
APIs, so cratectl inspects and verifies them like any publication.

- Each npm version keeps the source dist-tags that name it.
- Python files keep their name, version and SHA-256.
- Nexus package documents and index pages are counted as `derived` and
  not copied; cratectl builds its own.
- A later `sync` copies only new versions and moves `latest` with them.

### Docker

Map a Docker repository to a cratectl OCI repository. The importer reads
through the registry API Nexus serves under `/repository/NAME/v2/`, so no
connector port is needed.

- Every manifest, by tag or by digest, is copied with its children and
  blobs, and every digest is checked. Plans count blobs as `referenced`.
- A tag that cratectl already points elsewhere is a conflict and is left
  unchanged. A tag that this migration set and the source has moved since
  is moved by the next `sync`, so `latest` can keep up before cutover.
- `cutover` sets the repository's write policy to DENY, so pushes are
  refused.

### Roles

Users are never migrated. To carry access over, name each source role and
the cratectl actor that should hold it:

```sh
cratectl migrate-nexus plan ... --map npm-src=npm-libs \
  --grant npm-consumers=npm-consumer --grant npm-publishers=npm-publisher
```

The plan follows nested roles and translates only repository-view
privileges on mapped repositories: `read` and `browse` become read, and
`add` and `edit` become write (which cratectl grants only with read). Every
other privilege is listed under `untranslated_privileges` for you to decide:

- privileges for all repositories;
- unmapped repositories;
- `delete`;
- application privileges;
- write without read.

`sync` applies the listed grants; review them in the plan first. A grant
on a `restricted` cratectl repository is what admits the actor.

### Scale

One thousand 4 KiB raw assets took about 3.7 s to plan, 36 to 44 s to sync
(23 to 28 assets/s) and 2 s to verify. Nexus ran under emulation, which bounds
this rate. For larger repositories, sync in passes with `--max-assets`;
the checkpoint resumes where each pass stopped.

## Artifactory

`cratectl migrate-artifactory` accepts the same subcommands and flags (ADR 0137). Use the server base URL as `--source` (for example `https://artifactory.example.internal`), and a user with read access.

- Files are found by walking the folder and file info APIs, and each copy is checked against Artifactory's SHA-256.
- On editions that allow it, cutover blacks out the mapped repositories, and rollback lifts the blackout.
- On Artifactory OSS, freeze writes by hand and add `--source-frozen` to `cutover` and `rollback`. Cutover then records the source inventory fingerprint, and rollback reports whether the source changed since cutover.

## Pulp

`cratectl migrate-pulp` accepts the same subcommands and flags (ADR 0138). Use the Pulp API base URL as `--source`.

- File repositories migrate to generic repositories, downloaded through each repository's distribution and checked against Pulp's SHA-256.
- RPM repositories migrate to RPM repositories, Python repositories to PyPI repositories and container repositories to OCI repositories (ADR 0200).
- Debian (`deb`) repositories migrate to APT repositories (ADR 0222). Each package goes to the pool path its control stanza names. Distribute a simple or structured publication of the repository's latest version first; a distribution serving an older one is refused. Sign the migrated repository's InRelease before apt reads it.
- Maven repositories migrate to Maven repositories (ADR 0223): artifacts and metadata files keep their Maven paths. Checksum files are not copied, from any source: cratectl computes them.
- Gem repositories migrate to RubyGems repositories through the push API (ADR 0224). Distribute a publication of the repository's latest version first.
- npm repositories migrate to npm repositories (ADR 0225), each tarball with the dist-tags Pulp's package document gives its version.
- Ansible repositories migrate to Ansible repositories (ADR 0226): collections through the Galaxy upload API and roles at their role paths. A repository holding collection signatures, marks or deprecations is refused, since they do not migrate.
- Hugging Face repositories only cache the Hub, so they are not copied (ADR 0227): create a cratectl Hugging Face proxy of the same Hub instead. The plan says so, and verify refuses a mapping of one.
- Pulp cannot freeze a repository, so freeze writes by hand and add `--source-frozen` to `cutover` and `rollback`.

## From Harbor

Harbor projects hold container images and OCI artifacts. Copy them into
cratectl OCI repositories (ADR 0150):

```bash
cratectl migrate-harbor plan --source https://harbor.example --username admin --password-file /private/harbor.pw \
  --config /private/cratectl.json --state /private/harbor-state --map apps=oci-apps
cratectl migrate-harbor sync ...     # repeat until it copies nothing
cratectl migrate-harbor verify ...
cratectl migrate-harbor cutover --authorize-source-change ...   # Harbor read-only
cratectl migrate-harbor sync ... && cratectl migrate-harbor verify ...
```

`rollback --authorize-source-change` makes Harbor writable again. Digests
are preserved; tags already pointing at other digests in cratectl are
reported as conflicts and left unchanged.

To carry project members over, name each member and the cratectl actor
that should hold it, for example `--grant alice=alice --grant ci-group=ci`:

- guests read;
- developers, maintainers and project administrators read and write.

Project administration, robot accounts and unnamed members are listed in
the plan under `untranslated_members`.
