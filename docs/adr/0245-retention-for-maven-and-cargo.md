# 0245. Retention for Maven and Cargo, and holds that keep a whole version

Status: accepted. Extends ADR 0155.

## Problem

Maven and Cargo repositories accepted no retention policy. A hold protected one
file. Where a version has several files, retention could retire a POM and leave
its held jar, which nobody can use without the POM.

## Decision

1. **Maven releases.** A version is every file in the directory of its version
   whose name starts with the artifact and the version: the POM, the main file,
   files with a classifier and signatures. The package is the group and artifact.
2. **Maven snapshots.** Each `-SNAPSHOT` version is a package of its own and its
   builds are the versions, so a policy keeps the newest builds of every
   snapshot. Files without a timestamp are one build.
3. **Left alone in Maven.** Version lists, stored checksums and files that are
   not named after their directory belong to no version.
4. **Cargo.** A version is its crate and the package is the crate's name.
5. **Holds.** A hold on any file of a version keeps all its files, in every
   format whose versions have several. The plan reports them as held, and the
   worker checks again before it retires each file.
6. **Git LFS** still accepts no policy, for the reason in ADR 0155.

## Consequences

- Builds rank by their upload, like the versions of every format. Snapshots
  imported in another order than they were built rank in the order of import.
- A hold placed while a run is retiring a version keeps the files that are left.
  The retired ones can be restored.
- Retention does not read dependencies. It can retire a parent POM or a crate
  that a kept version needs. The minimum time without a download (ADR 0240)
  keeps what is in use.
- No schema change is needed.
