# 0180: The scan agent generates SBOMs with a pinned syft

Status: accepted. Local macOS ARM64 evidence with stock syft 1.57.2 and
osv-scanner against real PostgreSQL. No Linux replay yet. No schema change:
the policy is a repository setting.

## Problem

GOAL section 7 asks cratectl to "generate or ingest" SPDX and CycloneDX
SBOMs, using maintained engines with pinned versions in sandboxed workers.
cratectl ingested SBOMs only (docs/operator/sbom.md). A scan of content without an
attached SBOM failed with "no SBOM is attached to these bytes". So intake
assessment depended on every publisher attaching one.

## Decision

1. **A policy opt-in.** `"generate_sboms": true` in a repository's
   vulnerability policy asks the scan agent to generate an SBOM for each
   queued item that has none. As with secret scanning and code analysis,
   the policy also releases the package's bytes to its scanner actors, and
   the agent refuses to run without the pinned tool the policy needs
   (`--syft` and `--syft-sha256`).
2. **Unpack without running.** The agent reads the bytes and checks their
   digest. It unpacks gzip tars, plain tars and zips, keeping only regular
   files with clean relative names. It skips links and devices, ignores
   duplicate names and bounds the file count (20,000) and expanded size
   (1 GiB). An unsafe name refuses the whole package. Java archives are
   staged whole for syft's own reader, and other bytes are staged as a
   single file.
3. **A maintained engine, isolated.** syft runs on the staged directory
   with its directory and installed-package catalogers
   (`--override-default-catalogers image,directory`). That finds a
   package's own identity, such as an npm tarball's `package.json` or a
   wheel's `METADATA`, and anything it bundles, such as lock files or
   embedded jars. syft runs as osv-scanner does: in a separate process,
   with an empty environment and a private temporary directory, with no
   update check, a 2-minute limit and output bounded by the SBOM size
   limit.
4. **Attached, then scanned.** syft writes CycloneDX and SPDX documents in
   one run, each bounded by the SBOM size limit. The agent attaches both to
   the artifact through the SBOM API as the scanner actor, so they are
   journaled and bound to the artifact's digest. It then scans the
   CycloneDX document with osv-scanner. The scanner name records syft and
   its version.
5. **No package, no clean result.** An SBOM in which syft found no package
   URL is not attached, and the scan fails with "the SBOM generator found
   no package in these bytes". The content stays held under review.

## Consequences

- What syft cannot identify stays unidentified. A NuGet package without a
  lock file, or a crate without `Cargo.lock`, yields only what syft's
  catalogers read. A package with no recognizable metadata fails its scan,
  rather than passing as clean.
- An SBOM a publisher attached is used as before; generation applies only
  to content without one.
- Generated SBOMs replace nothing a publisher attaches later: a later SBOM
  in the same format replaces the generated one, and the next
  scan uses it.
