# 0236. Let selectors grant npm packages and scopes

Status: accepted. Extends ADR 0176.

## Problem

Path selectors grant part of a restricted repository, but only on the
generic and Maven `/r/` paths. A team that owns the `@acme` scope of a shared
npm repository could be given the whole repository or nothing.

## Decision

An npm request that names one package carries a path that begins with the
package's name:

| Request | Path |
| --- | --- |
| package document, dist-tags, publication | `@acme/words/` |
| one version's document | `@acme/words/1.0.0` |
| tarball | `@acme/words/-/words-1.0.0.tgz` |

The selector `@acme/` therefore grants a scope and `@acme/words/` one package,
to read or also to write. Expressions compare the same path with a leading
`/`. The names are the ones the npm adapter itself parses, so a request cannot
be admitted for one package and read another. A path that is not clean, or a
request that names no package or several, carries none and stays refused. This
covers search, attestations, signing keys and `npm ping`.

A group passes the path to its members. A restricted member then admits the
actor's selected packages only.

## Consequences

A selector already stored on a restricted npm repository granted nothing
before this change and now grants what it says. Review those before upgrading.

Other native protocols still ignore selectors. Search stays hidden from an
actor that has only selectors. No schema change is needed.
