# Pub repositories (Dart and Flutter)

A hosted repository with `format: pub` is a pub hosted URL at
`/pub/REPOSITORY`. Stock `dart pub` and `flutter pub` resolve, download and
publish packages there.

```json
{"name": "dart", "format": "pub", "mode": "hosted", "require_review": true}
```

## Consume packages

Store the token in an environment variable, never in a file the project
commits. The client reads the variable at each request:

```bash
dart pub token add https://cratectl.example.test/pub/dart --env-var CRATECTL_PUB_TOKEN
export PUB_HOSTED_URL=https://cratectl.example.test/pub/dart
dart pub get
```

To use the repository for only some dependencies, name it per dependency
instead of setting `PUB_HOSTED_URL`:

```yaml
dependencies:
  greeter:
    hosted: https://cratectl.example.test/pub/dart
    version: ^1.0.0
```

### Flutter

A Flutter application also resolves the Flutter SDK's own hosted
dependencies, such as `collection`, `meta` and `vector_math`, from
`PUB_HOSTED_URL`. Point it at a group of your hosted repository and a proxy
of pub.dev (see Group Pub repositories) rather than at the hosted repository
alone:

```bash
flutter pub token add https://cratectl.example.test/pub/flutter --env-var CRATECTL_PUB_TOKEN
export PUB_HOSTED_URL=https://cratectl.example.test/pub/flutter
flutter pub get
```

Flutter packages are stored and served as published, with their `sdk:
flutter` dependencies and `environment: flutter:` constraints, which the
client resolves against its own Flutter release.

## Publish

Set `publish_to: https://cratectl.example.test/pub/dart` in `pubspec.yaml`,
then run `dart pub publish`, or `flutter pub publish` for a Flutter package,
with a writer token. `flutter pub publish` resolves the package's own
dependencies first, so it needs the same `PUB_HOSTED_URL` as consumption.

The server refuses an archive in any of these cases:
- links or other special members;
- escaping or case-duplicate names;
- a missing, ambiguous or invalid `pubspec.yaml`;
- a `publish_to` that names another server.

Published versions are immutable: different bytes for an existing version
return 409.

Deny, delete and restore versions through the usual decision and lifecycle
APIs. Their paths are `packages/NAME/versions/VERSION.tar.gz`. A denied or
deleted version disappears from listings, so clients resolve an older version
instead.

## Proxy another Pub repository

A repository with `mode: proxy` reads another hosted Pub repository through
the upstream source settings. It is read-only. Set `PUB_HOSTED_URL` and
`dart pub token add` to the proxy URL exactly as for a hosted repository.

```json
{"name": "dart-upstream", "format": "pub", "mode": "proxy",
 "settings": {"upstream": {"url": "https://pub.example.test/",
   "networks": ["203.0.113.0/24"], "credential_ref": "pub-origin"},
  "cache": {"fresh_seconds": 600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

Listings advertise only versions whose archive is inside the upstream URL and
carries an `archive_sha256`. Each archive URL in a listing points back to the
proxy as `sha256/DIGEST/NAME-VERSION.tar.gz`. The proxy fetches the archive on
first download and checks its bytes against the advertised digest. The
archive's pubspec must also match the listing. Retracted versions stay
retracted.

Deny or review versions by the pinned path and its digest. Cached versions
are still served when the upstream is down, also after a restart.

If the upstream serves archives from another host, or redirects archive
downloads there (often to signed object storage), add that host as a
download source; set `allow_signed_query` when its URLs carry a signature.
The proxy follows a redirect only into the upstream or a download source,
and sends each its own credential, if any:

```json
{"name": "dart-upstream", "format": "pub", "mode": "proxy",
 "settings": {"upstream": {"url": "https://pub.example.test/",
   "networks": ["203.0.113.0/24"], "credential_ref": "pub-origin"},
  "download_sources": [{"url": "https://storage.example.test/pub-archives/",
   "networks": ["198.51.100.0/24"], "allow_signed_query": true}],
  "cache": {"fresh_seconds": 600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

The public pub.dev serves its archives itself, so a proxy of it needs only
the upstream `https://pub.dev/`. See ADR 0093.

Hosted Pub replicas can pull the archives a proxy has cached, never its
listings: they serve those versions without upstream retractions (ADR 0197; see
[replication](replication.md)).

## Group Pub repositories

A repository with `mode: group` gives clients one URL over ordered hosted and
proxy Pub repositories. It is read-only.

```json
{"name": "dart-all", "format": "pub", "mode": "group",
 "settings": {"members": ["dart-team", "dart-shared"],
  "namespace_owners": {"words/": "dart-shared"}}}
```

Each package name belongs to one member: its entry in `namespace_owners`, or
else the first member that holds any version of it. Only that member's
versions are listed, so a lower member cannot add or replace versions of the
package. A denied or deleted version in the owner keeps the name owned, and
the package disappears from the group instead of coming from another member.
Archive URLs in group listings are pinned to the owner's digest as
`sha256/DIGEST/NAME-VERSION.tar.gz`.

Readers need access to the group and to the owning member. Review on the group
or on the owner applies.

Proxy members answer only for package names no hosted member owns, so a
public package never replaces a private one of the same name, wherever the
proxy sits in `members`. Such a name comes from the first proxy member whose
source lists it; if that proxy's source cannot be read, the request fails
rather than trying the next one. Pin a name to a hosted member with
`namespace_owners` to keep it off every proxy. See ADR 0094.
