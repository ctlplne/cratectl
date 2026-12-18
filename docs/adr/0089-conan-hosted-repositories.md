# 0089: Serve hosted Conan 2 repositories

Status: accepted. Hosted recipe and package revisions through the Conan 2
REST API (revisions capability). Local macOS ARM64 evidence with stock
Conan 2.35.0; Linux and CI replay pending. Groups follow in ADR 0099 and
proxies in ADR 0101. Metadata and signature files were added later (see
Consequences), and so was `conan remove`, through the artifact lifecycle.

## Problem

FMT.CONAN requires Conan repositories that the stock `conan` 2 client uses
unchanged for `upload`, `install`, `list`, `search` and `download`.

A Conan 2 server stores revisions:
- a recipe revision holds `conanfile.py`, `conanmanifest.txt` and optional
  `conan_export.tgz` and `conan_sources.tgz`;
- a package revision, under a recipe revision and a package ID, holds
  `conaninfo.txt`, `conanmanifest.txt` and `conan_package.tgz`.

The client uploads each file with its own PUT, sorted by name, so the
manifest always comes last. The revision ID is the MD5 of the manifest's
file lines; the package ID is the SHA-1 of `conaninfo.txt`.

Recipes are Python programs. The client runs them; cratectl must not.

## Decision

1. **Endpoint.** A hosted repository with `format: conan` is served at
   `/conan/REPOSITORY`. Clients add that URL with `conan remote add`.
2. **Authentication.** Conan asks for credentials after a 401 and calls
   `v2/users/authenticate` with Basic credentials. cratectl answers with the
   tenant token itself as the bearer token: it mints no credentials of its
   own. `v1/ping` needs a credential too; the client authenticates and pings
   again, and the answer carries `X-Conan-Server-Capabilities: revisions`.
   Conan 1 with revisions enabled logs in through `v1/users/authenticate`,
   which answers the same way, and uses the same revision API after that.
3. **Storage.** Files are stored at
   `conan/NAME/VERSION/USER/CHANNEL/RREV/export/FILE` and
   `.../RREV/package/PKGID/PREV/FILE`, with `_` for an absent user or channel.
   Only the six file names above are accepted. A file never changes:
   identical bytes are accepted again and different bytes conflict (409).
4. **Uploads.** Each PUT is staged and synced, bounded (1 MiB for text,
   512 MiB for archives) and checked against `X-Checksum-Sha1` when sent.
   - Archives must be gzip tar files of regular files, directories and
     contained relative symlinks, within member and expansion limits.
   - Text files must be UTF-8. `conaninfo.txt` must match its package ID.
     Conan 2 hashes the file itself. Conan 1 writes extra sections and
     hashes only part of the file, the way `ConanInfo.package_id` does:
     - `[settings]` without `None` values;
     - its own true-valued `[options]`, plus one entry per dependency named
       in `[requires]` or `[options]`;
     - `[requires]` as `name/version/user/channel/id` and revisions.

     A Conan 1 file whose ID also covers `python_requires` or `conf`, which
     it does not write, cannot be checked and is refused.
   - A manifest must be canonical, hash to the revision in its URL and list
     exactly the stored `conanfile.py` and archive members, or
     `conaninfo.txt` and package archive members. Symlinks hash their
     target, as the client does. A package manifest also needs its recipe
     revision's manifest. A manifest before its files gets 409; one that does
     not verify gets 422.

   The manifest commits through the mutation journal and records the digest
   of every file it was verified against. The transaction rechecks them.
5. **Complete revisions.** Listings, `latest`, file lists, package search and
   file downloads see only complete revisions: a manifest and every file it
   bound, all current and consumable. A package revision is listed only
   under a complete recipe revision. Revisions are ordered newest first by
   their manifest's commit time.
6. **Reads.** Each file resolves through the shared read path. Package search
   returns each package's newest `conaninfo.txt`, within the metadata byte
   budget. Reference search matches the client's glob against
   `name`, `name/version` and the full reference.
7. **Removal.** `DELETE` returns 405. Revisions are withdrawn with the
   decision and lifecycle APIs, which keep audit, holds and retention.

## Consequences

- Denying or deleting any file of a revision withdraws the revision, so
  `conan install` reports the binary or recipe as missing. Restoring it
  lists the revision again.
- A revision whose upload was interrupted stays incomplete and invisible
  until the client uploads again. If its archives are rebuilt with different
  bytes, the stored partial files conflict; withdraw them through the
  lifecycle API or create a new revision.
- One reference's listing reads at most the native version limit of files.
  Larger listings fail rather than truncate.
- Search in hosted and proxy repositories pages through recipe files in path
  order, under the narrowest name prefix its pattern allows. It reads at most
  the native version limit per page and leaves package files out. A
  reference whose files continue on the next page is held back until all its
  files are read, so a repository of any size is searched completely.
- Group search still reads one bounded listing per member (ADR 0099).
- Metadata files: a revision may also hold `metadata/...` files (one to
  eight safe components, at most 64 MiB each), the files Conan keeps in a
  revision's metadata folder. They include the signature files a
  publisher's signing plugin writes under `metadata/sign/`. They are inert
  bytes outside the manifest, listed and served with their complete revision,
  and immutable like the revision's other files. cratectl never signs or
  verifies them; the client's verify plugin does.
- `conan remove` maps onto the artifact lifecycle, as native OCI deletes do.
  A writer's DELETE of a reference, recipe revision, its packages, one
  package or one package revision soft-deletes each current file under that
  prefix in one journaled mutation (reason `native conan remove`). A held
  file refuses it, and a removed file is restorable within retention.
- `checksum_deploy` deduplication remains. Groups are ADR 0099 and proxies
  ADR 0101.
