# Leave with everything a tenant has

An administrator can take a whole tenant out of cratectl: the files, what is recorded about
them, and the journal. The folder can be read without cratectl.

```sh
cratectl export --config /private/admin.json --output /backup/my-team --tree
cratectl export-verify --input /backup/my-team
```

The configuration is that of an administrator's CLI. The folder holds data of the whole tenant,
so keep it as private as the server. `export-verify` needs no server and no credential. Both
run on Linux and macOS.

| Path | Content |
| --- | --- |
| `export.json` | what the folder holds. It is written last, so a folder without it is incomplete |
| `records.jsonl` | one record a line |
| `journal.jsonl` | the journal, with the hash of each entry |
| `objects/sha256/AB/ABCD…` | every file once, named by its SHA-256 |
| `files/REPOSITORY/…` | with `--tree`, the same files at the paths that clients know |

If the export stops, run the same command again. It goes on with the byte that it needs next.
Run it again later, and it reads the records and the journal anew and fetches only files that
are new. Until it has everything, the earlier export in the folder stays complete.

The journal has an entry `tenant.export.started` for each export, with the account that made it.

An export is a copy that needs no cratectl. To bring back cratectl itself, keep a
[backup](live-recovery.md).

## Use the files

With `--tree` ordinary tools read the folder. For example:

```sh
pip install --no-index --find-links /backup/my-team/files/python my-package
npm install /backup/my-team/files/npm/my-package/-/my-package-1.0.0.tgz
GOPROXY=file:///backup/my-team/files/go GONOSUMDB='*' go mod download example.com/module@v1.0.0
oras cp --from-oci-layout /backup/my-team/files/images/my-app:1.0 registry.example.com/my-app:1.0
```

Each image is an [OCI layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
with its tags. Every other file is at the path that it has in its repository. Lists that
cratectl makes when a client asks, such as an APT or RPM index, are not files. Make them with
the tools of the format, for example `dpkg-scanpackages` or `createrepo_c`.

The paths are second names of the files in `objects`, so they take no more room. Copy the
folder with `rsync -aH` to keep it so. A path that your file system cannot hold is listed in
`export.json` as `tree_skipped`. Its file is in `objects`.

## What is left out

- Files that policy lets nobody have, that wait for a review or that were deleted. `export.json`
  lists them as `withheld`, and their records say why. Allow or restore a file first if you
  want it.
- Files that proxies cached, unless you add `--with-caches`. They belong to their sources.
- Credentials of any kind. Settings refer to credentials of sources by name.
- Work in progress, checks of this installation's storage, and the list of downloads, which
  has [an API of its own](downloads.md). The first line of the records names each kind that
  is left out, and why.

A file that is damaged in cratectl's storage does not keep the others from leaving. The export
then ends with an error that names it. [Repair](storage-inventory.md) or delete that file, and
run the export again.

Files that the tenant no longer has stay in `objects` when you run an export again. Make a new
folder to be rid of them.

## The records

The first line describes the export. `journal` is the head of the journal at the moment that
all records show, and `export` the number of the export's own entry in it:

```json
{"kind":"export","version":1,"tenant":"my-team","export":4711,"schema_version":23,"journal":{"tenant":"my-team","sequence":4711,"hash":"…"},"taken_at":"2026-12-25T12:00:00Z","kinds":["…"],"left_out":{"…":"…"}}
```

Every other line is `{"kind": KIND, "record": {…}}`. Files also have `available`: whether
people could have the file at that path. The last line is `{"kind":"end","counts":{…}}`.
Times are in UTC, and bytes are written as `\x` with hexadecimal digits.

| Kinds | What they hold |
| --- | --- |
| `repositories`, `repository_configurations`, `repository_lifecycle`, `repository_labels`, `repository_templates` | each repository with its format, mode, access and settings, the earlier settings, its state and labels |
| `repository_grants`, `repository_path_grants`, `repository_owners`, `repository_owner_teams`, `cargo_owner_actors`, `cargo_crate_owners` | who may read, write and manage. A grant of a team has the name `@team` |
| `artifacts`, `artifact_properties`, `artifact_lifecycle`, `tags`, `npm_tags`, `python_yanks`, `npm_sources`, `native_sources`, `git_lfs_locks` | each file with its repository, path, SHA-256, size, time and the metadata of its format; its properties; deletions; tags |
| `content_decisions`, `artifact_scans`, `artifact_sboms`, `artifact_vex`, `vulnerability_waivers`, `intelligence_feeds`, `intelligence_snapshots`, `go_checksum_*`, `go_module_checksum_receipts` | what was allowed or denied, and on what evidence |
| `artifact_hold_cases`, `hold_matters`, `hold_matter_*`, `retention_*`, `purge_schedules` | holds, and policies with their runs |
| `release_stages`, `releases`, `release_approvals`, `release_promotions`, `release_stage_current`, `release_bundle_signatures`, `release_distributions`, `release_closure_objects`, `builds`, `build_artifacts` | releases with their manifests, approvals and signatures, and builds with what they made and used |
| `scim_resources`, `scim_role_mappings`, `oidc_providers`, `saml_providers`, `ldap_directories`, `workload_trust_policies`, `passkeys`, `emergency_access` | accounts and groups, and how people and jobs sign in. Passkeys are public keys |
| `notification_endpoints`, `queue_policies`, `replication_conflicts`, `integrity_schedule*`, `tier_schedules`, `cas_reclaim_schedules` | webhooks, limits and schedules |

For example, the paths and digests of one repository:

```sh
jq -r 'select(.kind=="artifacts" and .record.repository=="python") | .record | "\(.digest)  \(.path)"' records.jsonl
```

## Prove it later

`export-verify` reads every byte again and follows the journal's chain to the head that
`export.json` names. Compare that head with a [checkpoint](../journal-export.md) that you kept
somewhere else. To let others check the folder, sign `export.json` with your own key. It
contains the digests of the records and the journal, and these name every file:

```sh
openssl pkeyutl -sign -rawin -inkey signing.pem -in export.json -out export.json.sig
```

The [decision](../adr/0264-a-tenant-can-leave.md) says why the export has this form.
