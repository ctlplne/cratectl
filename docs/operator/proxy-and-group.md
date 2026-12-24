# Governed proxy and group operations

Generic, Maven, npm, PyPI and OCI have early hosted/proxy/group implementations.
Native metadata and graph rules differ by format; see the npm, Python and OCI
operator guides for their tested operations and open limits. This document does
not qualify full format parity or production.

A **proxy** copies a requested package from one configured source. A **group**
tries approved source repositories in an explicit order. Every download still
checks the caller's authority and the decision on the exact SHA-256 bytes. A cache
state of `ready` means durable bytes are cached; those bytes can still be quarantined.

```mermaid
flowchart LR
  A[Authorized client request] --> B{Fresh cache?}
  B -->|Yes| G[Current grant and digest policy]
  B -->|No| C[Commit retrieval lease and generation]
  C --> D[Check DNS IPs and credential authority]
  D --> E[Stream and sync bytes; check Maven checksum]
  E --> F[Commit fenced reference, cache state and journal]
  F --> G
  G --> H[Verify stored bytes and recheck authority]
  H --> I[Serve exact bytes, range or conditional response]
```

The retrieval **generation** is a counter. A worker must present the generation
and private lease token it acquired. If a later worker or an operator expires
that operation, the old worker cannot publish its result. After a process crash,
an expired lease can be reclaimed. A live lease causes bounded waiting and then
HTTP 503 with `Retry-After: 1`; this is not a completed download.

## Configure a public Maven proxy

Create the following JSON in a workspace file and use the management CLI with
POST `/api/v1/repositories` and a stable idempotency key:

```json
{
  "name": "maven-central",
  "format": "maven",
  "mode": "proxy",
  "access": "tenant",
  "require_review": true,
  "settings": {
    "upstream": {
      "url": "https://repo.maven.apache.org/maven2/",
      "networks": ["0.0.0.0/0", "::/0"]
    },
    "cache": {
      "fresh_seconds": 300,
      "negative_seconds": 30,
      "stale_seconds": 0,
      "require_checksum": true,
      "allow_no_store": false
    }
  }
}
```

These CIDRs permit public IPv4/IPv6 addresses. Private, loopback and link-local
addresses are independently blocked unless the server operator authorizes them
with `--allow-private-upstreams`. DNS results are checked on every new connection;
the socket connects to a checked IP, and HTTPS verifies the original hostname
using the host's configured CA trust. An existing connection stays bound to its
already checked IP. Environment HTTP proxies are not used.

A source's 404 is remembered for `negative_seconds`. It also ends the stale
window of bytes the source served before, so a file the source removed is not
served again during an outage. A client can demand a recheck with
`Cache-Control: max-age=0` or `no-cache`, as pip 26.1 does with every index
request and pip 26.2 does with `--refresh-package`. If the source fails for a
transient reason, the 404 stands until its original time ends. After that, or
when the source refuses the request, the proxy and its groups stop with an error.
NuGet, Composer, CRAN, Conda and editor catalogs are stricter: they never rest
on an earlier answer, so a failed recheck stops them at once.

The default freshness/negative/stale values are zero when omitted, so specify the
windows you want. Current validation allows freshness through one day, negative
caching through one hour and stale windows through seven days. These are initial
safety bounds, not license/edition controls; broader operator configuration remains
required. Admission budgets are configured with `--transfer-concurrency` (16),
`--proxy-concurrency` (4) and `--tenant-proxy-concurrency` (32). Keep a request slot
outside proxy work.

Tenants share the first two budgets (ADR 0239). A tenant that is alone may use
them all. While others are active, the last quarter goes only to tenants that
hold less than an equal share. A tenant over its share gets 503
`transfer_saturated` with `Retry-After: 1`; the others are still served. Each
server process keeps its own shares.

Maven intake checks SHA-256 or SHA-1 source sidecars. A mismatch publishes no
reference. If `require_checksum` is false, missing source sidecars are recorded as
unavailable, never as verified. Partial responses and unexpected encodings are not
published. Changed bytes lose previous manual approval; unchanged bytes retain it.

Source cache-control directives can shorten the window; `must-revalidate` prevents
stale serving. `max-age` (less `Age`) or `s-maxage` takes precedence over
`Expires`, as RFC 9111 requires, since CDNs often relay a long-past origin
`Expires` beside a current `max-age`; without them a past or invalid `Expires`
leaves nothing fresh. Source `no-store` rejects byte storage unless an operator explicitly
sets `allow_no_store`. The local conformance fixture uses that override for its own
private repository bytes. This is a controlled repository copy, not an unrestricted
HTTP cache. Redirects must remain in the same scheme, authority and base path,
except into a configured download source: formats that take download sources
(npm, PyPI, OCI, Cargo, Composer, Git LFS, Bazel, Skills, Hugging Face, Chef,
CocoaPods, Ansible, Pub, Helm and NuGet service-index proxies) follow a redirect
only into one, with that source's own credential, and accept a signed query only
where the source sets `allow_signed_query`.

## Bind private upstream credentials

Load credentials with `--upstream-credentials` from a private regular JSON file
of at most 64 KiB. Use mode 0600 on Linux and macOS, or a protected owner ACL on
Windows. The server rejects symbolic links and checks the file before connecting to
PostgreSQL. Each key is `TENANT/REFERENCE`. Its object has `value`,
`allowed_url` and optional `authentication` (`bearer`, the default, or `basic`).
For Basic authentication, the private value is `username:password`. Use a
customer-managed secret provisioning process to write actual values; never put
those values in API JSON, shell arguments, event records or repository URLs.

Repository configuration contains only `credential_ref` and matching
`authentication`. The server refuses references from another tenant, another
scheme/host/port, a path outside `allowed_url`, or another authentication scheme.
The server operator owns both the credential binding and the private-network
ceiling. A tenant administrator's repository allowlist can only narrow that ceiling.
Private credential values currently require a server restart to reload. Proxy
and group settings have a versioned administrator replacement workflow; see
[source configuration](source-configuration.md) for preview, rollback, cache
revalidation and controlled credential rotation. Hot private-provider reload
remains required work.

## Restrict repositories and select sources

`access: tenant` preserves ordinary tenant role permissions. `access: restricted`
requires an explicit actor grant, except the tenant administrator. PUT
`/api/v1/repositories/NAME/grants` with an idempotency key and JSON fields `actor`,
`read`, `write`. Write also requires read plus a writer/admin service-token role.
On a restricted repository, setting both booleans false revokes that actor.
Tenant-wide access and tenant-administrator authority are unaffected by that
individual grant record. The full tenant audit journal
requires an administrator; readers cannot inspect unrelated restricted packages.

A Maven group can use the following settings:

```json
{
  "members": ["internal", "maven-central"],
  "namespace_owners": {"com/example/": "internal"}
}
```

The sources must exist in the same tenant, use the same format, and currently
cannot themselves be groups. The caller needs permission on the group and each
consulted source. Only a not-found result permits fallback; denial, unavailable
sources and checksum failures stop resolution. The longest matching namespace
owner prevents public fallback even if the owned internal package is absent.
A group can require stronger review; it cannot weaken source policy.

### Stop dependency confusion

npm, PyPI, Maven, Go and OCI groups can take versions of one package from several
members. Anybody who publishes a higher version of your package's name at the
public source could then reach your builds. Protect the names you publish:

```json
{
  "members": ["npm-internal", "npm-public"],
  "protect_hosted_names": true
}
```

No proxy in the group then answers for a name that one of its hosted members has
published. This also holds after you retire, deny or purge every version, and
while the public source is down. Names that no hosted member has published still
come from the proxies, so reserve a name you have not used yet with
`namespace_owners`. In Maven a name is the group and artifact together, and in
OCI an image that has a manifest.

The setting is off unless you turn it on. You can turn it on in a group that is
in use, through [source configuration](source-configuration.md). Do not turn it on
for a name whose older versions your builds still take from the public source.

NuGet and Cargo groups give a whole package to the first member that has it: put
your hosted members first. Generic groups choose each path the same way. The other
formats let a hosted member keep its names, as their guides describe.

### How a group chooses

Ordinary artifact paths select the first matching source. Maven discovery now
uses the [native metadata view](maven.md), merging versions, plugin prefixes and
snapshot extension/classifier mappings under current grants and digest policy.
Recursive groups, complete format/client/lifecycle/scale campaigns and broader
per-content selectors remain unfinished in the capability ledger.

### Search generic, Maven and Git LFS groups

For Git LFS object IDs, exact owner rules and source inspection, see
[Find an object by ID](git-lfs.md#find-an-object-by-id).

`GET /api/v1/repositories/NAME/artifacts?q=TEXT` searches a generic or Maven
repository by case-insensitive literal substring of path or digest. On a
group it lists, for each matching path, the reference the group's pull order
serves from local state. A proxy member contributes only paths it has cached
with a current, fresh retrieval from its configured source. Search never
fetches upstream content. When a preferred proxy member's cached copy is
stale or unknown, a read could fetch different bytes, so the path is omitted
rather than listed from a lower member. Paths from members you cannot read,
and denied or deleted references, are omitted too. A page examines at most
1,000 member paths and continues with its cursor.

Use **Inspect** on a result or request
`GET /api/v1/repositories/NAME/artifacts/reference?path=PATH` with the
URL-encoded path. The response names the member selected at inspection
time. It can change after a policy update, a new publication or a cache
refresh. Group inspection always enforces the current read policy, including
for administrators. A missing or stale preferred proxy entry returns 404.
Generated Maven checksums, merged metadata and repository indexes have no
single group reference. Read those through the Maven endpoint.

If a full result exceeds the metadata budget, add `metadata=omit` to the
list query for summaries. A group lookup limits each generic or Maven
member's metadata to 32 KiB. For a larger hosted record, inspect the
selected member directly with appropriate access.

```sh
curl --get --header @/private/auth.header \
  --data-urlencode q=acme/app --data-urlencode limit=50 \
  https://registry.example/api/v1/repositories/all/artifacts
```

## Explain and recover a request

- GET `/api/v1/repositories/NAME/cache?path=COORDINATE` shows the retrieval state,
  generation, freshness/stale deadlines and last upstream status/error. It never
  returns lease tokens or credential values.
- PUT the same `/cache` path with JSON `{"path":"COORDINATE"}` and an idempotency
  key to expire the entry and fence an in-flight worker. The response means the
  next authorized request will retrieve/revalidate; it does not claim work ran.
- `Cache-Control: no-cache` on an ordinary download requests upstream revalidation.
- `X-Cratectl-Cache` identifies `hit`, `filled`, `revalidated` or explicit `stale`.
  `X-Cratectl-Repository` identifies the selected authority within the tenant.
- Stale serving requires a configured window and an observed transient failure.
  Current denial or required review still wins. Authentication rejection, authority
  violations and known checksum mismatch cannot use stale bytes. A source's
  `no-cache`, `must-revalidate` or `Vary: *` rules out stale use of that response
  in every format. Verified files a format never revalidates (Git LFS objects and
  LuaRocks, Skills, Swift and Terraform archives) are not withdrawn by an outage,
  and Composer, CRAN and Conda catalogs are never served stale.
- HTTP 403: inspect both repository grants and the exact digest decision. HTTP 502:
  inspect the cache state, approved source, credential binding and checksums.
  HTTP 503 with Retry-After: wait for the bounded retrieval/admission lane.

Lease lifetime is currently 150 seconds and upstream work has a 120-second budget.
SQL locks are bounded at five seconds and statements at thirty seconds. These
budgets, cache retention/reconciliation, interrupted multi-node retrieval and
complete large-object campaigns still require production qualification. Pending
outbox rows now have the [dedicated worker](jobs.md) for event projection and
storage-integrity checks. Scanner, external-delivery and cleanup handlers remain
unimplemented; their effects must not be inferred from those builtin jobs.

## Private certificate authorities

Start `cratectld serve` with `--upstream-ca-file PATH` to trust a PEM bundle
of private CAs, in addition to the system roots, for every upstream TLS
connection. Network allowlists and credential bindings still apply.
