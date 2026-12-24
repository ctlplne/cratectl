# 0251. Let selectors grant Go modules, crates and NuGet packages

Status: accepted. Extends ADR 0176, 0236, 0242 and 0243.

## Problem

A restricted Go, Cargo or NuGet repository could be given to an actor whole or
not at all.

## Decision

1. A request that names one package carries a path that begins with its name:

| Request | Path |
| --- | --- |
| any request for a Go module | the request's own, `example.test/acme/!words/@v/v1.0.0.zip` |
| a crate's index entry | `acme-words/` |
| a crate's download, yank or unyank | `acme-words/1.0.0` |
| a NuGet package's versions or registration | `acme.words/` |
| a NuGet package's file, registration leaf or listing change | `acme.words/1.0.0` |

2. Go paths keep the escaping of the protocol, in which `Words` is `!words`. Crate
   names and package IDs are in lower case.
3. A crate or a NuGet package is named only in the body of its publication. A
   writer with any writable selector there may send one, as for PyPI. The path is
   set from the package before anything is published.
4. Cargo and NuGet first read a document that holds the repository's addresses.
   It names no package. A reader with any selector there may read it.
5. Owners of a crate, searches, the git index of Cargo and the relayed checksum
   database of Go name no single package and stay closed.

A group passes the path to its members.

## Consequences

- A selector already stored on such a repository granted nothing before this
  change and now grants what it says. Review those before upgrading.
- `example.test/acme/` selects every module below that path.
- A go command that checks public modules through this repository's relay needs a
  grant. Keep private names in `GONOSUMDB`, as before.
- Tenant search does not show selected packages of these formats.
- The remaining formats still ignore selectors.
