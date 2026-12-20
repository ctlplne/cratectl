# 0205: npm packuments date their versions

Status: accepted. Local macOS ARM64 evidence with stock npm 11.16.0,
pnpm 12.30.1 and Yarn 4.19.0; Linux replay pending.

## Problem

Current stock JavaScript clients hold back fresh releases by default, using
the publication times in a package's metadata document (its packument):

- Yarn 4.19's `npmMinimalAgeGate` defaults to 1440 minutes. Yarn
  quarantines a version that its packument's `time` object does not date,
  as well as one younger than the gate.
- pnpm 12's built-in `minimumReleaseAge` is also 1440 minutes and reads the
  same object. Its default is not strict: a version without a time is
  installed as if it were mature.

cratectl's packuments carried `name`, `versions` and `dist-tags` only. Stock
Yarn with its defaults therefore installed nothing from any cratectl npm
repository, even versions published days before, and pnpm's default gate
silently held nothing back (DEFECT.0213). GOAL section 6 names pnpm and Yarn
beside npm as required clients.

## Decision

1. **Time object.** Every full packument served by a hosted, proxy or group
   npm repository carries a `time` object. It dates each listed version in
   the registry's format (UTC, to the millisecond). `created` and
   `modified` are the earliest and latest of those times. A version without
   a known time is left undated, and a packument with no dated version has
   no `time` object.
2. **Hosted versions** are dated by their publication to that repository,
   the creation time of the version's tarball reference. A replica's copy
   is dated by its arrival at the replica, so replicated content never
   appears older there than it is.
3. **Proxy versions** carry the upstream's own time, recorded with the
   version's source descriptor when the catalog was read (ADR 0005),
   whether or not its bytes are cached. A version the upstream did not
   date stays undated. Clients then apply their own policy for undated
   versions, as they would against the upstream.
4. **Group versions** carry the time of the member that answers for them,
   so precedence (ADR 0005, ADR 0094) decides the time as it decides the
   bytes.
5. **Single-version documents** (`/PACKAGE/VERSION`, `/PACKAGE/TAG`) are
   unchanged, as in the public registry.
6. **Not a cratectl policy.** The times let the clients' own gates work.
   cratectl's own maturity hold (`vulnerability_policy.min_age_seconds`)
   remains the governed control. It decides from the same publication and
   cache times (`maturity_clock`), whatever a client is configured to do.

## Consequences

- Stock Yarn 4.19 and pnpm 12 install from cratectl with their defaults
  and hold back versions younger than a day. A client that wants a version
  published moments ago sets `npmMinimalAgeGate: 0` (Yarn) or
  `minimumReleaseAge: 0` (pnpm), or names it in the client's own exclusion
  list.
- Each existing packument's bytes and ETag change once. A packument grows
  by about 40 bytes per version, within the existing metadata budget
  (`--native-metadata-bytes`).
- Evidence: `TestNPMRepositoriesWithStockPnpmAndYarn`. Against the parent
  commit, Yarn's default gate refused a two-day-old version and pnpm's
  default gate installed versions published seconds earlier. With the
  repair, both took the two-day-old versions, hosted, through a group and
  through a proxy.
