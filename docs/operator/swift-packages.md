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
swift package-registry login https://cratectl.example.test/swift/swift-packages/ \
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
restored. Scope and name compare without case. Signed publication
(`--signing-identity`) is refused with `422` because signatures are not yet
verified.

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

## Group hosted Swift registries

A repository with `mode: group` gives SwiftPM one registry URL over ordered
hosted Swift repositories. It is read-only.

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

```sh
swift package-registry set https://cratectl.example.test/swift/swift-all/
```

Readers need access to the group and to the owning member. Review on the
group or on the owner applies. Publishing to a group answers `405`. See
ADR 0103.

## Limits

Hosted and group modes only: proxy and replication are not implemented. Signed
releases are refused. Search uses the registry endpoints or the management
listing API.
