# 0141: Measuring scanner accuracy against a labeled corpus

Status: accepted. Local macOS ARM64 measurement with osv-scanner 2.7.1,
gitleaks 8.30.1 and osv.dev archives fetched 2026-12-16; no Linux replay
yet.

## Problem

GOAL section 6 requires a labeled, legally usable corpus and independently
grounded expected results, to measure false positives, false negatives,
freshness, coverage and resource use (SEC.CORPUS-FP-FN). The scan adapters'
behaviour was only shown on hand-made fixtures.

## Decision

1. **Labels independent of the scanner's data.** The vulnerability corpus
   comes from GitHub's reviewed advisories, fetched through its public API by
   `scripts/build_scan_corpus.py` (CC-BY-4.0, each case cites its advisory).
   The scanner reads osv.dev's archives, a separate curation that aggregates
   several sources. Each advisory affecting one package gives two cases:
   - a version the advisory's own range names as vulnerable (an inclusive
     bound), which must be reported;
   - its first patched version, which must not be reported for that advisory.

   Selection is deterministic and recorded in the file. Secret cases use
   each provider's documented token format as positives, and placeholders,
   digests, UUIDs and secret references as negatives. Credential-shaped
   values are generated at run time from templates, so the corpus stores
   none.
2. **The real adapters.** `cratectl scan-corpus` runs the same osv-scanner
   and gitleaks code paths as the scan agent, both pinned by SHA-256, with
   offline databases. It runs one scanner process per ecosystem, so each
   ecosystem's time and peak memory are measured.
3. **Report.** True/false positives and negatives, precision and recall,
   per ecosystem and in total. Ecosystems without a database are reported
   `uncovered`, never clean. Failed scans are reported `failed`. Each
   archive's advisory count and newest modification time give the feed's
   age. Every miss and false positive is listed by case.

## Consequences

Accuracy claims cite a reproducible measurement. A disagreement between
curations, such as the Go vulnerability database marking every version of
an unversioned major-version module path affected when GitHub names a fix,
shows as a false positive against these labels and is reported as found.
The corpus measures matching of known advisories. It does not measure
detection of undisclosed or malicious code, for which no labeled feed is
used.
