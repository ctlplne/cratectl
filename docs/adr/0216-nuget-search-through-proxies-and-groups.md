# 0216: NuGet search through proxies and groups

Status: accepted. Local macOS ARM64 evidence with stock .NET SDK 10.0.403;
Linux replay pending.

## Problem

Only hosted NuGet repositories answered searches. `dotnet package search`
through a proxy failed with "The source does not have a Search service!",
and so did a search through a group, so a group could not be searched for
the packages its members provide.

## Decision

1. **Proxies** advertise `SearchQueryService` and answer searches when they
   name their remote's search resource (`settings.nuget_search`, its exact
   URL). The proxy forwards only the parameters a NuGet client sends, `q`,
   `skip`, `take`, `prerelease` and `semVerLevel`, each once and bounded, to
   that exact URL with its configured credential, and refuses redirects.
2. **Policy filters results.** Of each result, the proxy keeps the versions
   its flat container would list under current decisions and lifecycle, the
   same rule as its listing, and drops a result left with none. Version and
   registration URLs name the proxy; the remote's own URLs, download counts
   and unsafe links are not passed on. A malformed or duplicated result, or
   a failed remote, fails the search (502). The remote's total is reported
   as it stands.
3. **Groups** advertise and answer searches over their members in order: a
   hosted member's catalog search and a proxy member's remote search (a
   proxy without a search resource contributes nothing), each for the
   results up to the requested page, at most 1,000. Each package ID is
   listed once, in order of first appearance. The group's own view of the
   ID decides its owner and versions, as for its flat container and
   registrations; the owner's own result describes it, and an ID the owner
   did not return shows only its ID. Another member's description is never
   shown for a package it does not own. The total is the sum of the
   members' totals. A member's failure fails the group's search.

## Consequences

- `dotnet package search` finds packages through NuGet proxies and groups,
  and its exact match lists versions through their registrations.
- A group's results show what the group would install: a package a hosted
  member owns is never described by a proxied remote's search.
- Totals through proxies and groups are approximate, and group paging
  beyond 1,000 results returns nothing.
- Search results are not cached; every search through a proxy reaches its
  remote.
- Evidence: `TestNuGetSearchThroughProxiesAndGroupsWithStockDotnet` and
  `TestNuGetSearchThroughProxiesAndGroups`. With the proxy configured as the
  parent commit allows, stock dotnet reported "The source does not have a
  Search service!" through the proxy, and the proxy's service index listed
  no search resource.
