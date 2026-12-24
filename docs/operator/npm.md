# npm repositories, publication and tags

Create a hosted repository with format `npm` through the management API or CLI.
Use its `/npm/REPOSITORY/` URL as the npm registry and scope the service token to
that path in a private npm configuration file. A reader token installs packages;
a writer or administrator token publishes and changes distribution tags.

Publish with ordinary `npm publish --ignore-scripts`. Publish a prerelease with
`--tag next`, then use `npm dist-tag add PACKAGE@VERSION stable` or
`npm dist-tag rm PACKAGE stable`. Tags change independently of immutable version
tarballs. `npm install PACKAGE@latest` and `npm install PACKAGE@next` resolve the
current pointer, while an exact version and lockfile retain their version/digest.
The registry never runs uploaded package scripts. Test consumers use
`--ignore-scripts` to avoid running fixture scripts as well.

Metadata at `/npm/REPOSITORY/PACKAGE` contains only versions currently permitted
by repository policy. `/PACKAGE/VERSION` or `/PACKAGE/TAG` returns one version.
Tag management uses the native `-/package/PACKAGE/dist-tags` routes. A denied
digest hides every alias of those bytes within the repository, including tags,
and blocks direct tarball reads. Repository inventory lets an administrator
inspect quarantined references and issue an explicit manual decision.

Full metadata carries a `time` object dating each listed version: hosted
versions by their publication to the repository, proxy versions by the
upstream's own time, and group versions by the member that answers for them
(ADR 0205). Stock pnpm and Yarn read it for their release-age gates. Yarn
4.19 and pnpm 12 hold back a version younger than a day by default. To
install a version published moments ago, set `npmMinimalAgeGate: 0` in
`.yarnrc.yml` or `minimumReleaseAge: 0` in `pnpm-workspace.yaml`, or name
the package in the client's own exclusion list. Configure pnpm like npm,
with the registry and token in `.npmrc`. Configure Yarn with
`npmRegistryServer` and `npmAuthToken` in `.yarnrc.yml`, and publish with
`yarn npm publish`.

Use `npm search NAME --json` with the same configuration to find visible
packages in a hosted repository. Search matches case-insensitive terms in
package names. It returns the visible `latest` tag target or, when that
target is unavailable, the highest visible semantic version. The result
includes the selected package description when present. Use
`--searchlimit` to request up to 100 packages. Search uses current grants,
digest decisions and retained lifecycle state. Proxy and group search
uses retained archives whose catalog is currently admitted. Unless you
[turn on upstream search](#search-a-proxys-upstream), it never contacts an
upstream. A group preserves its existing version, tag and
namespace precedence. A current cached upstream absence can admit a
lower member. An unknown or expired selected catalog hides the result
until a normal package request refreshes it.

### Search a proxy's upstream

A proxy normally finds only what somebody has already fetched. To find the
upstream's packages as well, set `"npm_search": true` in the proxy's settings.
Each search then goes to the upstream's `-/v1/search`, with only the text, the
size and the offset, so the upstream learns what your people search for.

- A package that is denied, retired or waits for review is left out. A proxy
  that requires review shows only what you have allowed.
- A group with such a proxy searches it too, within the first 100 results. Turn on
  [protect_hosted_names](proxy-and-group.md#stop-dependency-confusion) as well:
  the group then describes your own packages by your own versions.
- A group finds nothing for somebody who may not read all of its members.
- If the upstream does not answer, the search fails. It does not return an empty
  list.
- The total is the upstream's own and counts packages that were left out.

If metadata returns `metadata_budget_exceeded`, inspect the package's version,
tag and metadata volume, then size the server's `--native-version-budget`,
`--native-tag-budget` and `--native-metadata-bytes` for available memory and work.
The default budgets are 10000 versions, 128 active tags and 8 MiB metadata.
The registry returns no partial index. Retrying an unchanged oversized request
will not repair the condition.

Intake reads package metadata from the tarball's `package/package.json` and checks
that its name and semantic version match the published coordinate. Outer publish
metadata cannot replace the dependencies described by those bytes. The default
input budgets are 24 MiB for the encoded publish document
(`--npm-publish-bytes`), 64 MiB expanded archive bytes (`--npm-expanded-bytes`),
10000 archive entries (`--npm-file-budget`) and 1 MiB for package.json
(`--npm-package-json-bytes`). Expanded headers and padding also count. Operators
can size these budgets; package.json must fit the expanded-byte budget.

An `invalid_npm_archive` response means the archive needs to be regenerated or
its budgets inspected. It must contain one matching package.json, valid gzip/tar
data and unambiguous paths inside `package/`. Links must stay inside the archive,
resolve to members and avoid cycles or linked parent directories. Devices,
traversal paths and Windows drive/stream path interpretations are rejected.
These checks validate the container and coordinate; they do not assess whether
package code is safe. Unassessed content remains explicitly unassessed.

For an upstream, create an npm repository with mode `proxy`, an `upstream` URL,
explicit network CIDRs and an operator credential reference. Its cache settings
control freshness, negative caching and explicit stale use. A normal npm install
uses this repository's `/npm/REPOSITORY/` URL. Catalog and tarball requests use the
same governed retrieval machinery; exact source bindings survive restart and
metadata refresh. New reads still enforce current grants and digest decisions.

If tarballs live under a separate authority/base path, add it to
`settings.download_sources` with its own URL, CIDRs and credential reference.
Metadata cannot grant network access or forward another source's credentials.
Up to 16 explicit download sources are accepted. URL queries, embedded credentials
and cross-authority redirects are rejected. Private destinations also need the
server's operator network ceiling. See [proxy configuration](proxy-and-group.md).

Create a mode `group` npm repository with an ordered `members` list. It merges
versions, keeps the first source for each collision and uses that source's tags.
A denied or quarantined first-source version cannot fall through to another
member. Namespace owners can reserve `@private/` or an exact `package-name/` for
one member. While a proxy member's origin is down, a name the proxy has not
cached stops the lookup, even when a hosted member has it, because the origin
might hold it too. Reserve your own packages with namespace owners to keep them
installable, or [protect the names you publish](proxy-and-group.md#stop-dependency-confusion).
Readers need access to each selected member; a missing grant fails
the group request. Group endpoints accept native reads; publish and tag mutations
go to the appropriate hosted member.

If a frozen install fails, keep the lockfile and check the active
credential, the group's read grant and the dependency's digest decision.
Retry with a fresh package store and `pnpm install --frozen-lockfile` or
`yarn install --immutable` after access is restored. A client that
already has the bytes may install without contacting the registry.
During an upstream outage a cached copy is usable only within its
permitted stale window. An upstream `must-revalidate` directive prevents
that fallback.

A review-required proxy initially hides unfetched versions. Request the
conventional `/npm/REPOSITORY/NAME/-/NAME-VERSION.tgz` path to perform quarantined
intake, inspect repository inventory and review its exact digest. For scoped
packages this development route repeats the full scoped name in the filename.
Approval makes that validated version visible. Each source descriptor needs its
own archive/metadata validation; approval is not inferred from an unvalidated URL.

An invalid integrity value, archive or dependency disagreement creates no tarball
reference. Its coordinate remains blocked in metadata and groups. After repairing
the upstream, an administrator can expire that exact cache path through the cache
API, or revalidate its retained pinned download URL. Active negative-cache entries
hide unavailable tarballs until their configured deadline. Use inventory metadata
and the cache API's last-error classification to distinguish these cases.

## Registry signatures and provenance

A proxy relays its upstream's registry signatures and provenance
attestations so that `npm audit signatures` verifies them through cratectl
(ADR 0163). Each version keeps the registry's `dist.signatures` beside its
pinned integrity. The repository serves the upstream's signing keys at
`/npm/REPOSITORY/-/npm/v1/keys`, and a version's attestations at
`/npm/REPOSITORY/-/npm/v1/attestations/NAME@VERSION`. Before keeping
attestations, cratectl checks that each names the version and its tarball's
sha512 digest. Attestations for another version fail with
`upstream_integrity_failure`. cratectl does not check the signatures; npm
does.

To have cratectl evaluate the signatures itself, pin the registry's keys
on the proxy, copying each key ID and key from its `-/npm/v1/keys`:

```json
{"settings": {"npm_signature_keys": [{"keyid": "SHA256:...", "key": "MFkw..."}], "...": "..."}}
```

The proxy then offers only versions with a registry signature by a pinned
key, every one of which verifies. A version whose signature is missing or
forged is withheld, and dist-tags naming it are dropped.

A group serves the keys of all its proxy members. Hosted packages carry no
registry signature, because cratectl does not sign. Through a group that
also serves upstream keys, `npm audit signatures` therefore reports hosted
packages as missing a signature. A hosted repository serves no keys, so npm
audits no registry signatures through it. npm 11 warns that it is
"Fetching verification keys using TUF failed" before reading the
repository's keys; the warning is expected.

### Required provenance

A proxy can require SLSA provenance from the publishers you trust. Supply
Sigstore's trusted root and the accepted identities:

```json
{"settings": {"npm_provenance": {
  "trusted_root": "<the contents of trusted_root.json>",
  "identities": [{"issuer": "https://token.actions.githubusercontent.com",
                  "subject_prefix": "https://github.com/npm/node-semver/"}]},
  "...": "..."}}
```

`trusted_root.json` is the file Sigstore distributes through its TUF
repository (for example `cosign trusted-root create`, or the copy in
sigstore/root-signing). cratectl verifies offline against it and never
fetches trust material itself.

When the proxy first fetches a version's tarball, it also fetches the
version's attestations. Each attestation must name the version's package
URL and tarball digest. The SLSA provenance's Sigstore bundle must verify,
as follows:

- a trusted Rekor log recorded the entry:
  - a Rekor v1 entry by its signed timestamp;
  - a Rekor v2 entry by its inclusion in a tree whose checkpoint the log
    signed, with the signature dated by an RFC 3161 timestamp from a
    timestamp authority of the trusted root (ADR 0182);
- the entry records this envelope and certificate;
- the Fulcio certificate chains to a trusted authority at each such time;
- the certificate's OIDC issuer and subject (the signing workflow) match an
  accepted identity;
- the DSSE signature verifies.

If any check fails, nothing is stored and the request fails with
`upstream_provenance_failure`. The version is then withheld from the
package's metadata, so npm resolves another. A stored tarball records the
workflow, issuer and log index that verified it.

A version published before provenance existed carries none, so it is refused.
A configuration change through `PUT .../configuration` lets refused
versions be verified again under the new policy. Integrity failures stay
refused. When the entry carries an inclusion proof, the proof must reach
the root hash of a checkpoint Rekor signed. Certificate transparency is not
checked.

This is early hosted/proxy/group proof. Unpublish, ownership, signature and
provenance policy beyond npm proxies, cross-authority redirects, signed-query URLs, full
npm/pnpm/Yarn compatibility, lifecycle and the complete fault campaign remain
required. There is no full format or production-readiness verdict.
