# 0242. Let selectors grant OCI images

Status: accepted. Extends ADR 0176 and ADR 0236.

## Problem

A team that owns the images below `acme/` in a shared, restricted registry
could be given the whole repository or nothing.

## Decision

An OCI request that names one image carries a path that begins with the image:

| Request | Path |
| --- | --- |
| manifest, by tag or digest | `acme/web/manifests/1.0.0` |
| layer or configuration | `acme/web/blobs/sha256:...` |
| upload | `acme/web/blobs/uploads` and its session |
| tags | `acme/web/tags/list` |
| referrers | `acme/web/referrers/sha256:...` |

The selector `acme/web/` therefore grants that image and any image named below
it, to read or also to write. The image is the one the OCI
adapter itself parses, so a request cannot be admitted for one image and read
another. A manifest refers only to layers of its own image, so a selected writer
cannot publish a layer it was not given.

The catalog names no image and stays closed. A group passes the path to its
members.

## Consequences

A selector already stored on a restricted OCI repository granted nothing before
this change and now grants what it says. Review those before upgrading.

Tenant search does not show selected images. It checks the whole graph of an
image, which the search of selected paths (ADR 0237) does not do. ADR 0243 adds
PyPI; other native protocols still ignore selectors. No schema change is needed.
