# 0215: NuGet registrations through proxies and groups

Status: accepted. Local macOS ARM64 evidence with stock PowerShell 7.7.1
(PSResourceGet 1.3.1) in a Linux container and stock .NET SDK 10.0.403;
Linux replay pending.

## Problem

PSResourceGet resolves a V3 feed only through its registrations
(`RegistrationsBaseUrl`). Hosted NuGet repositories served them, but proxies
and groups advertised only the flat container that dotnet restores from, so
PowerShell could find and install modules only from hosted feeds.
PSResourceGet never searches a generic V3 feed: it refuses name wildcards,
tags and find-all for any feed other than nuget.org, Artifactory, GitHub
Packages and MyGet, so registrations are all it needs.

## Decision

1. **Groups** advertise `RegistrationsBaseUrl/3.6.0` and answer
   registrations from the member that owns a package ID, for the versions
   the group's flat container lists under the group's and the member's
   policy. A hosted member's entries are its own; a proxy member's are built
   as below. Every URL names the group.
2. **Proxies** advertise and answer registrations when they name their
   remote's registration resource (`settings.nuget_registration`, the
   setting the published maturity clock already uses). Entries cover the
   versions the proxy's flat container lists under current policy and name
   the proxy in every URL, dependency registrations included.
3. **Stored versions describe themselves.** A version the proxy has stored,
   fresh and allowed, is described by its own validated nuspec, exactly as a
   hosted version is. What a client resolves then matches the bytes the
   proxy serves, and no origin request is needed: such versions still
   resolve while the remote's registrations are down.
4. **Other versions** are described by the remote's registration catalog
   entry: its ID (which must name the requested package), version, listing,
   publication time, descriptive fields and dependency groups, bounded. The
   index's pages are read inline or fetched, only from inside the
   registration resource, and gzip is decoded. ADR 0230 supersedes the
   original decision to fetch these entries on each request.
5. **Failure fences the index.** If a listed version needs the remote and
   the remote cannot be read, the index fails with 502 rather than omit the
   version. A version the remote's registrations do not describe has no
   entry. A proxy without a registration resource serves none, and a group
   whose owning member is such a proxy answers 404 for that package.

## Consequences

- PowerShell finds, installs and resolves dependencies through NuGet
  proxies and groups, as through hosted feeds.
- dotnet restore is unchanged: NuGet prefers the flat container when both
  resources are advertised.
- A first find during an outage still needs a local nuspec or a fresh
  registration snapshot and a current listing.
- Search through proxies and groups remained unserved here; ADR 0216
  serves it.
- Evidence: `TestNuGetRepositoriesWithStockPowerShell` (through a proxy, a
  group over the hosted repository and a group over the proxy) and
  `TestNuGetProxyRegistrationsFromRemoteAndStoredPackages`. Against the
  parent commit PSResourceGet reported that the proxy has no
  `RegistrationBaseUrl` resource, and the proxy's service index listed only
  the flat container.
