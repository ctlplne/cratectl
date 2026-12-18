# 0142: Static code analysis of Python packages

Status: accepted. Local macOS ARM64 evidence with stock Bandit 1.9.4; no
Linux replay yet.

## Problem

GOAL section 6 asks for comparison with "applicable code-analysis
capabilities" of the reference products (SEC.CODE-ANALYSIS). The scan
adapters covered vulnerabilities, secrets and malicious-package advisories,
but not the content of a package's own code.

## Decision

1. **A maintained engine.** Bandit (Apache-2.0, PyCQA) analyzes Python
   source. GOAL forbids building a superficial scanner.
2. **No execution.** Under `analyze_code` the scan agent fetches the
   package bytes through the scanner-only content endpoint and extracts only
   `.py` regular files. Links, absolute paths, escaping paths, oversized
   files and excessive counts are refused. The pinned Bandit runs with an
   empty environment, time and output limits and `--ignore-nosec`, so a
   publisher cannot silence findings. Bandit parses syntax trees; nothing is
   imported.
3. **Findings and policy.** Each issue becomes a `code` finding with the
   Bandit test ID, its CWE, the file and line, and its severity and
   confidence. `deny_code_severity` denies at or above a severity, with at
   least medium confidence. A file Bandit cannot parse fails the scan,
   because missing evidence is not clean.

## Consequences

Python packages get code-analysis results that the policy enforces, with
the evidence recorded. JavaScript is analyzed by ESLint (ADR 0188), JVM
bytecode by SpotBugs (ADR 0194) and Go modules by gosec (ADR 0195) behind
the same finding kind when the policy lists them in `code_languages`. Bandit's checks are pattern-based.
They find risky calls, not proven exploitable flaws, which is why
confidence and severity are kept.
