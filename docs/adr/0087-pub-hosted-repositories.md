# 0087: Serve hosted pub repositories to stock Dart and Flutter

Status: accepted. Hosted packages through the hosted repository API (v2).
Local macOS ARM64 evidence with stock Dart and stock Flutter 3.50.3; Linux
replay with Dart. Proxies (ADR 0093) and groups (ADR 0094) followed;
retraction and discontinuation are not implemented.

## Problem

FMT.PUB requires repositories that `dart pub` and `flutter pub` use unchanged.
The hosted repository specification defines what those clients call:
- `GET {hosted-url}/api/packages/NAME` lists versions with each version's
  pubspec, archive URL and SHA-256;
- `dart pub publish` asks `api/packages/versions/new` for an upload URL, posts
  the archive as `multipart/form-data`, follows the `Location` it receives and
  expects a success message there.

## Decision

1. **Endpoint.** A hosted repository with `format: pub` is the hosted URL
   `/pub/REPOSITORY`. Clients set `PUB_HOSTED_URL`, or `hosted:` in a
   dependency, and add a token with
   `dart pub token add URL --env-var NAME`.
   - Responses and errors use `application/vnd.pub.v2+json`; errors take the
     form `{"error":{"code","message"}}`.
   - Archive URLs share the hosted URL's prefix, so the client sends its
     token there too and no grants are needed.
2. **Archives.** A version is one artifact at
   `packages/NAME/versions/VERSION.tar.gz`.
   - Upload stages and syncs the bytes first, then inspects them without
     extracting or running anything. Accepted members are regular files and
     directories with contained, case-distinct names; links, devices and
     escaping names are refused.
   - `pubspec.yaml` must sit at the root and be one YAML document without
     aliases, anchors, merge keys or non-string keys.
   - It must declare a lowercase, non-reserved name and a canonical semantic
     version.
   - `publish_to`, if set, must name this repository.
   - The pubspec is stored as JSON with the artifact, and the listing returns
     it unchanged.
   - Archives are bounded to 100 MiB compressed and 256 MiB expanded.
3. **Publication.** The upload commits the version through the mutation
   journal, and `finalize` confirms the committed version.
   - Only writers receive an upload URL, and the upload passes the shared
     write gate.
   - A version never changes: identical bytes are idempotent, and different
     bytes conflict (409).
4. **Consumption.** Listings and archive reads go through the shared review,
   denial and lifecycle filters, in one snapshot per listing. `latest` is the
   newest stable version, or the newest prerelease if none is stable.

## Consequences

- Denying or deleting the newest version makes the client resolve an older
  one. Under required review a version is listed only after it is allowed.
- pub's own validations run in the client before upload. The server repeats
  only those that protect the repository.
- Flutter packages need no special handling: their `sdk: flutter`
  dependencies and `environment: flutter:` constraints are stored and served
  as published. A Flutter application resolves the Flutter SDK's hosted
  dependencies from `PUB_HOSTED_URL`, so Flutter teams point it at a group
  with a pub.dev proxy (ADR 0094). Stock Flutter 3.50.3 published a widget
  package, resolved, analyzed and tested an application through such a group.
- Retraction, discontinuation, security advisories and search (pub has no
  search command) remain.
