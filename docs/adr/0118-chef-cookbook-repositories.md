# 0118: Serve hosted Chef cookbook repositories through the Supermarket API

Status: accepted. Local macOS ARM64 evidence with stock Berkshelf 8.1.31; no
Linux replay yet.

## Problem

GOAL requires Chef cookbook repositories (FMT.CHEF). Berkshelf resolves a
Berksfile `source` by reading `universe`: each cookbook's versions with their
dependencies, `location_type` and `location_path`. For a Supermarket
location it reads `cookbooks/NAME/versions/VERSION` under that path and
downloads the document's `file`. Relative paths are joined with the source
URL, whose credentials Chef's HTTP client sends as Basic authentication.

## Decision

1. **Repository.** A hosted repository with `format: chef` serves a
   Supermarket subset at `/chef/REPOSITORY`. Berksfiles name it as a source,
   with a reader token supplied through the environment as the URL password.
2. **Publication.** A writer uploads a cookbook version with
   `PUT cookbooks/NAME/VERSION/NAME-VERSION.tar.gz`. The archive is a bounded
   gzip tar whose entries lie under one top-level directory holding a regular
   `metadata.json` whose `name` and `version` (two or three integers) match
   the path, with at most 256 `dependencies` of cookbook names to bounded
   version constraints. `metadata.rb` is Ruby and is never evaluated, so a
   cookbook without `metadata.json` is refused. Versions are immutable.
3. **Reads.** `universe` lists every cookbook's consumable versions under
   current decisions, review and lifecycle, with `location_type` `opscode`
   and `location_path` `/api/v1`. `api/v1/cookbooks/NAME/versions/VERSION`
   answers the version with a relative `file`, and that file serves the
   archive through the shared read path.
   The version route accepts the Supermarket's underscore spelling
   (`1_2_0`).
4. **Search.** In a hosted repository, `api/v1/search?q=Q` (with `start` and
   `items` up to 100) lists the cookbooks whose name or description
   contains `Q`, ignoring case, as `knife supermarket search` reads them,
   and `api/v1/cookbooks/NAME` describes one cookbook with its consumable
   versions newest first, as `knife supermarket show` does. Each cookbook
   is described by its newest consumable version under the decisions,
   review and lifecycle that `universe` applies; one with none answers
   `404`. Groups and proxies do not offer these endpoints.

## Consequences

- Berkshelf authenticates only through credentials in the source URL, which
  it prints in its output; keep tokens in the environment and treat
  Berkshelf logs as secret.
- Replicas (ADR 0109) re-inspect each cookbook; groups follow ADR 0119.
- Knife's signed `supermarket share` API and proxies are not implemented yet.
