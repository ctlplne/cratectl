# 0140: Reachability of vulnerabilities in Go executables

Status: accepted. Local macOS ARM64 evidence with stock syft, osv-scanner
2.7.1 and govulncheck 1.11.0; no Linux replay yet.

## Problem

GOAL section 6 requires "reachability/exploitability information where the
evidence supports it" and that package-level findings be kept apart from
application-specific exploitability (SEC.REACHABILITY). An SBOM scan only
says that a vulnerable module version is present.

## Decision

1. **Where the evidence supports it.** For a Go executable, govulncheck's
   binary mode compares the executable's linked symbols with the advisory's
   vulnerable symbols. A Go executable is recognized from its build
   information alone. Other artifacts get no reachability, and their
   findings stay package-level.
2. **Out of the registry.** Under the repository policy's
   `analyze_reachability`, the scan agent fetches the bytes through the
   scanner-only content endpoint. It stages the snapshot's Go OSV archive
   as a govulncheck database, then runs a pinned govulncheck (checked by
   SHA-256, version read from its build information) with an empty
   environment, a private directory, the local database only, and time and
   output limits. The executable is read and never run.
3. **Evidence.** Each matching finding (by ID or alias) records
   `reachability` (`called`, `imported` or `required`) and the trace, keeping
   the strongest level. Advisories govulncheck finds that the SBOM scan
   missed are added.
4. **Decision.** `deny_reachable_only` stops threshold and unscored denials
   only for findings proven `imported` or `required`. Missing analysis counts
   as reachable; secret and malicious-package denials are unchanged. A
   failed analysis fails the scan, so nothing is assessed without it.

## Consequences

Teams can serve executables that link a vulnerable package but never call
its vulnerable functions, with the evidence recorded, while executables that
call them are denied. The evidence is govulncheck's static analysis of
linked symbols. Reflection and dynamically chosen code paths are not
modelled, and source-level analysis of libraries is not attempted.

Against the full Go vulnerability database, a Go executable's standard
library needs its version as the purl states it. syft records it as
`go1.27.5` beside `pkg:golang/stdlib@1.27.5`, and osv-scanner reads the
version. The database's standard-library ranges carry no `go` prefix, so
every standard-library advisory ever published matched (DEFECT.0205). The
agent now scans the standard library at the purl's version; the stored SBOM
is unchanged. Full-database advisories carry no CVSS scores, so a policy
for them denies unscored findings.
