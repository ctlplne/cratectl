# Migrating from Nexus Repository

`cratectl migrate-nexus` moves hosted raw and Maven repositories from Nexus
Repository into existing cratectl hosted repositories through Nexus's public
REST API. Create the target repositories first, then map each source to its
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

The source is changed only by `cutover` and `rollback`. Roles and users are
inventoried, not migrated: translate them into cratectl grants explicitly and
never more broadly. Proxy and group repositories are recreated in cratectl,
not copied, and formats other than raw and Maven are reported as unsupported.

## Artifactory

`cratectl migrate-artifactory` accepts the same subcommands and flags (ADR 0137). Use the server base URL as `--source` (for example `https://artifactory.example.internal`), and a user with read access.

- Files are found by walking the folder and file info APIs, and each copy is checked against Artifactory's SHA-256.
- On editions that allow it, cutover blacks out the mapped repositories, and rollback lifts the blackout.
- On Artifactory OSS, freeze writes by hand and add `--source-frozen` to `cutover` and `rollback`. Cutover then records the source inventory fingerprint, and rollback reports whether the source changed since cutover.

## Pulp

`cratectl migrate-pulp` accepts the same subcommands and flags (ADR 0138). Use the Pulp API base URL as `--source`.

- File repositories migrate to generic repositories, downloaded through each repository's distribution and checked against Pulp's SHA-256.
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
