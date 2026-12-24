# Go modules

The named hosted and ordered-group profile is verified on both actual GitHub
Linux architectures at809e826:312stock Go1.27.3 checks and80named PostgreSQL
functions normally and under race. See the [native checkpoint](../../evidence/2026-11-07/go-module-809e826-native-checkpoint.json).
This is a scoped result; no full format or production verdict follows. The separate strict checksum-client profile
fails under DEFECT0126 on three native hosts; the312hosted/group profile uses
an explicit private-fixture GONOSUMDB bypass. Keep those claims separate.
Branch/revision queries, modules without root go.mod, full warm/offline caches,
GC, backup, migration and broader fault/scale/platform cases remain.
The new [historically authenticated offline preparation](../go-module-offline.md)
command passes ARM development checks but requires fresh native qualification.

Create a `go` repository in hosted mode using the console or repository API.
Its endpoint is `https://REGISTRY/go/REPOSITORY/`. A version is one immutable
bundle: the original module ZIP, its exact root go.mod, and version/time JSON.
The server verifies and syncs all three objects before publishing their references
and journal/outbox in one transaction. It never builds or executes uploaded code.

Go has a download protocol rather than a standard package-push command. Publish
a portable Go module ZIP with cratectl and a private writer configuration:

```sh
cratectl --config /private/path/writer.json --method PUT \
  --path '/go/REPOSITORY/ESCAPED_MODULE/@v/VERSION.zip' \
  --upload-file MODULE.zip --go-module-time COMMIT_TIME_RFC3339
```

The CLI validates a canonical Go ZIP route, PUT, upload-file and matching
timestamp before sending the request. The named native hosted/group profile includes real publication and consumption;
its exact-source candidate evidence is linked above.

Use a stable RFC3339 version creation time. A pseudo-version must carry that
same timestamp. Retain it on retries. Identical retries return the original
receipt; changing ZIP or info bytes at an existing version returns conflict.
An optional `--idempotency-key` binds the receipt to the authenticated actor and
exact repository/bundle; omitting it derives a stable actor-scoped coordinate
key. Current write authority is checked before replaying a receipt.

Latest discovery returns403when this module has retained versions but current
review/policy leaves none readable. It keeps404for an absent module and never
returns blocked version metadata. Continue to configure one explicit proxy.
The named native profile exercises empty/denied discovery; broader client and
fallback behavior remains subject to separate qualification.

The ZIP must contain paths beginning `MODULE@VERSION/`, using the original
unescaped module name. Its root go.mod must declare that exact module. URLs use
Go's uppercase convention: `example.org/Owned/app` becomes
`example.org/!owned/app`. Versions must be canonical and match their module's
major-version suffix. Branch aliases and revision queries remain unsupported.

Save credentials in a private NETRC file readable only by its owner. Bind its
machine name to the registry authority, including an explicitly configured port,
without a scheme or path. For `https://localhost:38443`, use
`machine localhost:38443`. The pinned Go client matches that authority exactly;
a hostname-only entry does not authorize this port. NETRC binds
a whole host; use a custom GOAUTH helper if credentials must be scoped to URL
prefixes. Keep credentials out of GOPROXY URLs and shell command arguments.
Trust the operator CA and use normal HTTPS verification:

```sh
export NETRC=/private/path/registry.netrc
export SSL_CERT_FILE=/private/path/ca.crt
export GOAUTH=netrc
export GOPROXY=https://REGISTRY/go/REPOSITORY/
export GOPRIVATE=YOUR_PRIVATE_MODULE_PREFIX
export GONOPROXY=none
export GONOSUMDB=YOUR_PRIVATE_MODULE_PREFIX
export GOVCS='*:off'
go mod download MODULE@VERSION
```

One explicit proxy and disabled VCS avoid an implicit source fallback.
GONOPROXY keeps private modules on this configured registry. GONOSUMDB prevents
private names from reaching the public checksum service; it does not provide a
private checksum database. The Go client still computes module sums. Public
checksum mirroring, imported trust and disconnected checksum behavior need
separate implementation and qualification.

A repository requiring review needs current approval for all three bundle
representations. Denial or missing approval of any one blocks native reads and
discovery of that version. Inspect the exact digests in the administrative
inventory before making decisions. Archive validation does not establish a clean
security scan. A cached client copy remains under the client's control; server
revocation governs new requests. Ordinary policy cannot erase downloaded files.

Groups provide one read endpoint over existing hosted Go sources. Create a
`go` repository in group mode with ordered `settings.members`. Publish through
a hosted member, then point GOPROXY at the group. Readers need authority on the
group and each consulted source. Discovery checks every source it consults; a
missing source grant stops the complete index instead of silently omitting it.

For a given version, the first source owns that coordinate. A denied, unreviewed,
retired or incomplete first-source version cannot be replaced by a lower copy.
Only a wholly absent coordinate permits normal ordered fallback. A group can
require stronger review than its sources; all three ZIP/mod/info representations
must meet that review before serving any sibling. Namespace owners in
`settings.namespace_owners` pin an escaped native module prefix ending in `/`
to one member, including when the pinned member lacks the requested version.
Complete version discovery and latest selection apply the same first-source and
review rules. Oversized views fail rather than returning truncated indexes.

These group rules have local unit/race and four integration-test compilations;
actual stock-client/PostgreSQL/browser and broader source/configuration races
remain unverified. Richer source recovery remains required.

## Fetch public modules through a proxy

Create a `go` repository in proxy mode ([ADR 0249](../adr/0249-go-proxies.md)).
Name the module proxy it fetches from and the checksum database that decides
which content belongs to a version:

1. Take the database's public key from a source other than the database. The key
   of `sum.golang.org` is in the go command's own source,
   `cmd/go/internal/modfetch/key.go`.
2. Fetch a signed tree head: `curl https://sum.golang.org/latest`.
3. Create the repository in the console, or send this to `POST /api/v1/repositories`:

```json
{
  "name": "golang", "format": "go", "mode": "proxy", "access": "tenant",
  "settings": {
    "upstream": {"url": "https://proxy.golang.org/", "networks": ["0.0.0.0/0", "::/0"]},
    "download_sources": [{"url": "https://storage.googleapis.com/proxy-golang-org-prod/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}],
    "cache": {"fresh_seconds": 3600, "require_checksum": true},
    "go_checksum_authority": {
      "endpoint": {"url": "https://sum.golang.org/", "networks": ["0.0.0.0/0", "::/0"]},
      "verifier_key": "NAME+HASH+KEY",
      "initial_checkpoint": "BASE64_OF_THE_SIGNED_TREE_HEAD",
      "proof_policy": {"mode": "retained"}
    }
  }
}
```

`proxy.golang.org` redirects large archives to the address in `download_sources`.
Without that entry they are refused.

Point `GOPROXY` at the repository, or at a group that lists a hosted repository
before it. Leave `GOSUMDB` at its default for public modules: the go command asks
cratectl for the database and verifies the answers itself. Keep private prefixes
in `GONOSUMDB`, so that their names are not sent there.

To use a source without a checksum database, leave out `go_checksum_authority`
and set `require_checksum` to `false`. cratectl then keeps the first content the
source sends for a version and checks it against nothing.

The go command reads the `go.mod` of many versions that it never downloads. With
an authority and without required review, cratectl serves those alone
([ADR 0250](../adr/0250-go-mod-files.md)). If large builds are slow at first,
raise `--proxy-concurrency` together with `--transfer-concurrency`.

A failed fetch is remembered for two seconds. A stored version is served without
asking the source for `fresh_seconds`, at most a day, or for less if the source
says so in `Cache-Control`. Afterwards the next request fetches the whole version
again. Set `cache.stale_seconds`, at most a week, to keep serving stored versions
that long while the source is down.

Defaults admit 64MiB compressed ZIP, 512MiB expanded bytes, 4MiB central directory,
16,384 entries and 1MiB root go.mod. Operators can configure ZIP/expanded/directory/
entry budgets through `--go-module-upload-bytes`, `--go-module-expanded-bytes`,
`--go-module-directory-bytes` and `--go-module-file-budget`. These are resource
budgets. A module over one of them is refused as `go_module_budget`. For example,
`github.com/Azure/azure-sdk-for-go` 68.0.0 has 65 MiB and 18,327 files. The file
budget can go up to 65,534. ZIP64, split archives, links and alternate path records are rejected.

Hosted versions use the shared retained-delete and verified-restore
operations (`PUT /api/v1/repositories/{repo}/artifacts/lifecycle`). Each of a
version's ZIP, go.mod and info is a reference, and reads check the whole
bundle, so retiring any one withdraws the version from `@v/list`, `@latest`
and every representation. A retired version cannot be published again, and
an identical upload is not replayed for it; restoring requires the exact
retained bytes.

For an offline copy, [export the retired version](../go-module-offline.md#export-a-retired-version-before-purge)
before purging it. Purge a version only after retiring **all three** paths. Use the
[repository purge procedure](../adr/0156-purge-retired-content.md) and
set `max_targets` to at least 3. Both manual and scheduled purges count
paths. The planner selects complete versions in escaped prefix order,
rounds the limit down to whole triples and reports `more` if another
eligible version exists. It counts retired paths in partial versions
under `skipped.incomplete`. A hold on one path protects all three, and
the youngest retirement must meet the requested age. After purge the
version cannot be restored. Inventory and CAS reclamation are separate
steps and retain shared bytes while any other reference needs them.

An enabled [purge schedule](storage-inventory.md#collect-retired-content)
requires `max_targets` of at least 3. On its next run, the worker disables
an older undersized schedule with `schedule_target_limit_too_small` and
leaves every version intact. Read the schedule, review the new limit
and resubmit it with its current revision and explicit authorization.

A release that names a Go ZIP also retains its matching `.mod` and
`.info`. After purge, scheduled collection keeps all three objects
wherever the release still references them. A separate export also
protects its objects until the server records cancellation or expiry.
If collection removes fewer files than the purge marked, check the
release manifest, export receipts and inventory before retrying.

Protocol and authentication: [official Go module reference](https://go.dev/ref/mod).
The [architecture record](../adr/0044-go-module-publication.md) explains admission
and the separate proxy/group requirements.
