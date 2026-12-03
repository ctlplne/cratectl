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

## Publish

Set `publish_to: https://cratectl.example.test/pub/dart` in `pubspec.yaml`,
then run `dart pub publish` with a writer token.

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
