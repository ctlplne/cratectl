# Swift package registries

A hosted repository with `format: swift` serves the Swift package registry API
(version 1) at `/swift/REPOSITORY/`. Stock SwiftPM publishes releases and
resolves `.package(id: "scope.name", from: "1.0.0")` dependencies from it. The
registry never evaluates `Package.swift`; it serves the manifest text that was
published.

```json
{"name": "swift-packages", "format": "swift", "mode": "hosted", "require_review": true}
```

## Configure SwiftPM

Use a reader token from a private file. SwiftPM stores the credential in the
keychain or, with `--disable-keychain`, in a netrc file.

```sh
swift package-registry set https://cratectl.example.test/swift/swift-packages/
swift package-registry login https://cratectl.example.test/swift/swift-packages/login \
  --token-file /private/path/reader.token --no-confirm
swift package resolve
```

Trust the operator CA in the platform trust store. `--allow-insecure-http` is
only for loopback development.

## Publish

Log in with a writer token, then publish from the package root. SwiftPM builds
the source archive; an optional `package-metadata.json` supplies description,
author, license, readme and repository URLs.

```sh
swift package-registry publish example.greeter 1.1.0 \
  --url https://cratectl.example.test/swift/swift-packages/
```

A version is immutable: the same bytes are accepted again, different bytes
return `409`, and a deleted version cannot be republished until it is
restored. Scope and name compare without case. Signed releases are
verified under the repository's signature policy; see Signed releases.

Archives are limited to 64 MiB (256 MiB expanded, 20,000 members). Each must
have one root directory with `Package.swift` whose first line declares
`swift-tools-version`. Links, encrypted members and escaping or case-colliding
names are refused.

## Review, delete and restore

Releases appear at `packages/SCOPE/NAME/VERSION.zip` in the Packages view. Under
required review a release is listed and downloadable only after its exact
digest is allowed. A denied digest disappears from release lists, metadata,
manifests and downloads. Lifecycle delete and restore act on the release in
the same way.

`GET /swift/REPOSITORY/identifiers?url=URL` returns identifiers whose current
releases declared that repository URL in their metadata.

## Group Swift registries

A repository with `mode: group` gives SwiftPM one registry URL over ordered
hosted and proxy Swift repositories. It is read-only.

```json
{"name": "swift-all", "format": "swift", "mode": "group",
 "settings": {"members": ["swift-team", "swift-shared"],
  "namespace_owners": {"example/": "swift-shared"}}}
```

Each package identity belongs to one member: its entry in `namespace_owners`
(a lowercase `SCOPE/` or `SCOPE/NAME/`), or else the first member that holds
any release of it. Only that member's releases are listed and served, so a
lower member cannot add or replace releases of the package. A denied or
deleted release in the owner keeps the identity owned, and the release
disappears from the group instead of coming from another member. Identifier
lookup through a group answers only for the owner's releases.

Hosted members own identities first. A proxy member answers only for an
identity no hosted member owns: the first proxy member, in order, whose
remote has the package serves its releases, and identifier lookup answers
from that proxy's cached releases. A namespace owner confines an identity to
its member even when that member does not hold it, so a pinned identity
never comes from a proxy.

```sh
swift package-registry set https://cratectl.example.test/swift/swift-all/
```

Readers need access to the group and to the owning member. Review on the
group or on the owner applies, also to what a proxy member serves: under
review, a group lists and serves only allowed releases. Publishing to a group
answers `405`. See ADR 0103.

## Proxy a remote Swift registry

A repository with `mode: proxy` serves a remote registry's releases. It is
read-only.

```json
{"name": "swift-remote", "format": "swift", "mode": "proxy",
 "settings": {"upstream": {"url": "https://registry.example.test/",
   "networks": ["203.0.113.0/24"]},
  "cache": {"fresh_seconds": 300, "negative_seconds": 30, "stale_seconds": 86400}}}
```

Each release is cached on first read, and only when the archive has exactly
the checksum the remote's release metadata names and passes the publication
rules. A signed remote release is cached only when the proxy's signature
policy names roots it verifies under; see Signed releases. A release that
does not verify is not listed until the remote
serves verifying bytes; read it directly to retry. A cached release never
changes, even if the remote later serves other bytes.

Denial, deletion and review apply as in a hosted repository. Under review,
only cached, allowed releases are listed; read a release directly to cache
it for assessment. When the remote is down, catalogs are served within the
stale window and list only cached releases. Identifier lookup answers from
cached releases. See ADR 0104.

Hosted Swift replicas can pull the releases a proxy has cached, with their
signatures, never its catalogs (ADR 0197; see [replication](replication.md)).

## Signed releases

Publishers sign releases with their own code signing certificate, and
cratectl verifies the signatures; it never signs. To accept signed releases,
an administrator gives a hosted or proxy repository the publisher's root
certificates:

```sh
curl --header @/private/admin.header --header 'Idempotency-Key: swift-roots-1' \
  --request PUT --data @policy.json \
  https://cratectl.example.test/api/v1/repositories/swift-packages/signature-policy
```

where `policy.json` is
`{"policy": {"swift_certificates": ["-----BEGIN CERTIFICATE-----..."], "require_signed": true}}`.
`require_signed` refuses unsigned releases; without it, unsigned releases
are accepted alongside signed ones. `{"policy": null}` removes the policy.

Publish with a P-256 key in PKCS#8 DER and the chain in DER, leaf first:

```sh
swift package-registry publish example.greeter 1.0.0 \
  --url https://cratectl.example.test/swift/swift-packages/ \
  --private-key-path key.p8.der --cert-chain-paths leaf.der root.der
```

The archive's signature, the metadata's and each manifest's must all verify,
by one code signing certificate under the policy's roots, or publication
fails with `422`:

- `swift_signature_untrusted`: the repository has no roots;
- `swift_signature_invalid`: a signature does not verify;
- `swift_signature_required`: the release is unsigned and signatures are
  required.

Signed releases are served with their signatures, in release metadata and
archive download headers, and their manifests keep their embedded
signatures. Consumers verify them with SwiftPM's `security` settings in
`registries.json`, for example `"onUnsigned": "error"` and
`"onUntrustedCertificate": "error"`, with the publisher's root in
`trustedRootCertificatesPath`.

The current policy applies to every read. Removing a root withholds the
releases it signed, and requiring signatures withholds unsigned releases:
listings omit them and reads answer `403`
`swift_signature_policy_unsatisfied`. A proxy without roots refuses signed
remote releases. A proxy's listing comes from its remote, so it can name a
version its policy withholds; reading that version answers `403`. Replicas
serve releases with their signatures. See ADR 0160.

## Login

`POST /swift/REPOSITORY/login` only confirms a credential, so stock
`swift package-registry login` works with a reader token against hosted
repositories, groups and proxies. SwiftPM appends `/login` only to a bare
host. It posts a login URL that has a path exactly as given, so name the
login endpoint: the registry URL followed by `login`. Given the registry URL
alone, SwiftPM posts to the registry root, and cratectl answers 404.

## Check package resolution

Use a clean checkout and a new client cache when checking registry
changes. After `swift package resolve`, inspect `Package.resolved`.
Each registry dependency should have kind `registry`, the expected
scope and name, and a version available from the selected owner.
A previously populated checkout can hide a registry outage.

The native Linux qualification job checks Swift 6.4.3 and the
architecture of the runner. The macOS job checks the pins from SwiftPM
and `xcodebuild -resolvePackageDependencies` separately, including
group resolution before and after a daemon restart. The Xcode checks
require a configured full Xcode installation with first-launch components
available. Xcode support remains pending a successful native run.

## Limits

cratectl does not check certificate revocation for release signatures;
SwiftPM can (`certificateRevocation`). Search uses the registry endpoints or
the management listing API.
