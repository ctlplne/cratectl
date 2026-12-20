# 0204: Retention for system packages, boxes, cookbooks and modules

Status: accepted. Local macOS ARM64 evidence with the stock clients named in
the journeys; Linux replay pending.

## Problem

ADR 0155 gave retention units to the formats whose rows first asked for
retention. APT, RPM, APK, opkg, Vagrant, Chef, Puppet and Bazel repositories
already honor lifecycle retirement in every native view, but had no
retention units. A keep-newest policy could not be applied to them.

## Decision

1. **Units.** Each of these formats stores one file per version, so each
   file is a version of its own, ranked by publication as ADR 0155 ranks
   every format:

   | Format | Version | Package |
   |---|---|---|
   | APT | pool file | package and architecture, from the pool path |
   | RPM | package file | name and architecture, from the stored NEVRA |
   | APK | package file | name from the index stanza, and architecture directory |
   | opkg | package file | name and architecture, from the control file |
   | Vagrant | box file | box and provider |
   | Chef | cookbook archive | cookbook |
   | Puppet | release archive | `OWNER-NAME` |
   | Bazel | source archive | module |

   Each unit is selected only from files the format validated at
   publication. Architectures and providers rank apart, so keeping the
   newest version keeps it for every architecture or provider that has
   one.
2. **Signed indexes.** APT, RPM, APK and opkg indexes are signed by the
   tenant. Retirement changes the live index, so its stored signature is
   fenced until the administrator signs the new index, as for any other
   retirement.
3. **Not covered.**
   - Nix: a store path's closure names exact paths. Retiring an older path
     could break a kept path that references it, and narinfo references
     are not yet recorded.
   - p2: the client publishes the repository's own indexes, so a retired
     bundle would stay listed.

## Consequences

- Each format's journey publishes an older and a newer version, retires
  the older one under a keep-one policy, and shows with the stock client
  that only the kept version resolves until the retired one is restored.
- Nix and p2 lifecycle rows keep retention as a named gap. ADR 0208 later
  gives p2 retention units, with served indexes that leave retired
  versions out, and ADR 0214 gives Nix store paths units that keep every
  kept path's closure.
