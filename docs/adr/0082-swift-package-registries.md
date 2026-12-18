# 0082: Serve hosted Swift package registries

Status: accepted. Hosted mode. Local macOS ARM64 evidence with stock SwiftPM;
no Linux or CI replay yet.

## Problem

GOAL requires Swift package registries (FMT.SWIFT). SwiftPM resolves
`.package(id: "scope.name", ...)` dependencies through the registry API
(SE-0292, API version 1) and publishes with `swift package-registry publish`.
A release is a zip source archive whose `Package.swift` is Swift code; the
registry must serve manifests without evaluating them.

## Decision

1. **Format and endpoint.** Repositories use `format: swift` and are served at
   `/swift/REPOSITORY/`. Only hosted mode exists; proxy and group creation are
   refused until each has its own qualified design (groups: ADR 0103, proxies: ADR 0104).
2. **Identity.** Scopes (1–39 characters, hyphen-separated alphanumerics) and
   names (1–100 characters, hyphen or underscore separated) follow the
   registry rules and compare without case. Archives are stored at
   `packages/SCOPE/NAME/VERSION.zip` in lowercase, so case variants share one
   immutable coordinate. Versions are strict SemVer 2.
3. **Publication.** `PUT /SCOPE/NAME/VERSION` takes the stock multipart body.
   The `source-archive` part is staged and synced before inspection and the
   reference commits through the shared mutation journal. Optional `metadata`
   (at most 64 KiB) is decoded into the documented fields; links must be
   HTTP(S) without credentials. Signature parts are verified under the
   repository's signature policy (ADR 0160); an unverified signature is never
   stored as if it were trusted. Same bytes are idempotent, different bytes conflict
   and a deleted version cannot be republished until restored.
4. **Bounded, inert inspection.** `internal/swiftpkg` opens the zip (at most
   64 MiB, 256 MiB expanded, 20,000 members) and refuses links, encrypted
   members, methods other than store and deflate, escaping or case-colliding
   names, file parents and anything outside one root directory. Every member
   is read so CRCs and sizes are checked. `Package.swift` and
   `Package@swift-X.swift` at the root are kept as text (256 KiB each, 1 MiB in
   all) with the tools version from the first line. No manifest is evaluated.
5. **Consumption.** Release lists, release metadata (with the archive sha256
   as `checksum`), manifests (with `alternate` links for language-specific
   manifests), archives (with a `Digest` header) and identifier lookup by
   declared repository URL send `Content-Version: 1`. Every read goes through
   the shared resolution path, so review, current denial, lifecycle state and
   repository grants apply. `POST /login` confirms the credential.
6. **Authorization.** The tenant credential is used as a bearer token
   (`swift package-registry login --token-file`) or a Basic password.

## Consequences

- Groups are ADR 0103, proxies ADR 0104 and signed releases ADR 0160.
  Releases replicate with their signatures.
- Clients must trust the server certificate through the platform trust store;
  `--allow-insecure-http` is for loopback development only.
