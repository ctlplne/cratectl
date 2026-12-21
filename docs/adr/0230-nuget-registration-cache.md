# 0230 Durable NuGet registration metadata

Status accepted. This amends ADR 0215.

## Observation

After a successful exact lookup, a new stock dotnet client still received
502 through a group when the registration endpoint returned 503. Neither
package had been downloaded. The proxy retained the flat version list but
discarded the remote descriptions needed by the next client.

## Decision

Use a separate retrieval for `nuget-catalog/registration/<id>`. The existing
tenant, repository and source revision identify the configured registration
resource. The common lease coalesces fills. Stage a single normalized
document in the tenant's blob store before committing its reference,
retrieval state and event. Check the configured authority, package ID,
version keys and dependencies before publication and on readback.

Each fill reads the index and up to 64 pages inside that resource. The
aggregate decoded input and the normalized snapshot each fit within the
smaller of the native metadata budget and 16 MiB. The version count is
bounded by the native limit and 10,000. Duplicate versions, inconsistent
page counts, malformed entries and failed pages invalidate the fill.
An index 404 follows the negative cache policy. A missing linked page
fails the refresh.

Record the shortest fresh and stale windows permitted by the repository
and every response. The NuGet resolver uses only the fresh window for
catalogs, even when the retrieval records a positive stale window.
A page requiring revalidation makes the entire snapshot require it.
An index validator alone cannot establish that external pages are unchanged,
so a refresh fetches them again. No expired or failed snapshot can supply
descriptions. A new flat version missing from a fresh snapshot triggers one
refresh. A version absent even from a successful new index still has no
remote entry under ADR 0215.

The stored document grants no access and contains no serving URLs. Read
the current group owner, repository grants, visible flat versions, stored
packages and admitted registration generation together after the remote
read. Prefer each fresh package's validated nuspec. Generate URLs for
the requesting repository. The separate maturity clock and search
resource retain their existing behavior.

## Regression checks

- `TestNuGetProxyRegistrationsAcrossDaemonRestartWithStockDotnet` counts
  origin reads across process replacement and fresh client homes.
- `TestNuGetProxyRegistrationsFromRemoteAndStoredPackages` changes policy
  and group membership during a page read and covers expiry, failed
  refresh, repeated cache headers, recovery and stored packages.
- `TestNuGetSearchThroughProxiesAndGroupsWithStockDotnet` repeats exact
  lookups during a registration outage before and after a digest denial.
