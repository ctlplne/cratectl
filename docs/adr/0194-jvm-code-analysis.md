# 0194: Static code analysis of JVM bytecode

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
SpotBugs 4.10.5 with find-sec-bugs 1.14.0 on Temurin 21, the stock JDK's
javac and jar, stock Bandit 1.9.4 and stock curl. SpotBugs also ran confined
by Landlock on Linux ARM64 in a container. No native Linux replay yet.

## Problem

Code analysis covered Python (ADR 0142) and JavaScript (ADR 0188). Java,
Kotlin and Scala packages, published as compiled jars and wars, went
unexamined: under `analyze_code` they were recorded with no code findings.
GOAL section 6 asks for maintained engines rather than a scanner written to
own every line.

## Decision

1. **A maintained engine and ruleset.** SpotBugs (LGPL-2.1), the successor
   to FindBugs, analyzes JVM bytecode; the find-sec-bugs plugin (LGPL-3.0)
   supplies its security detectors. Both are maintained and widely used.
   Analyzing bytecode covers every JVM language and needs no sources, which
   most published jars do not carry. cratectl runs them as separate
   programs and does not link or redistribute them.
2. **Languages by policy.** `jvm` joins `python` and `javascript` in
   `code_languages`. The agent refuses to start without the analyzers each
   listed language needs.
3. **Pinned installation.** The agent accepts the SpotBugs release only if
   the files of its `lib` and `plugin` directories, which hold what SpotBugs
   loads, match the digest the agent carries, the plugin jar only if its
   SHA-256 matches, and the Java runtime only if its SHA-256 matches
   `--java-sha256`.
4. **No execution.** SpotBugs parses class files with its own readers; no
   class from a package is loaded into the runtime, and nothing runs. The
   agent analyzes jars and wars, and stages a copy that holds only their
   class files and the archives they bundle one level deep, so manifests and
   other resources do not steer the analysis. SpotBugs runs confined as the
   other analyzers are (ADR 0181), with a bounded heap, time limit and
   report size. Deeper nesting, and any class file the agent cannot read,
   fails the scan, because unanalyzed code is not a clean result.
5. **No suppression by the publisher.** SpotBugs honors annotations whose
   type name ends in `SuppressWarnings` or `SuppressFBWarnings`, from any
   package, and no option disables that. In the staged copy, the agent
   renames each such type in the class files' constant pools, at the same
   length, so the annotations suppress nothing. ESLint's inline
   configuration and Bandit's `# nosec` are ignored for the same reason.
6. **Findings.** Only SpotBugs's security category is reported. A
   finding's confidence follows SpotBugs's priority (high, medium or low).
   Its severity follows SpotBugs's rank (1 to 9 high, 10 to 14 medium, 15
   to 20 low), except that weaknesses that let input run code, reach files
   or hosts, or read data are high: CWE-22, 77, 78, 88, 89, 90, 91, 94, 95,
   502, 611, 643, 917 and 918. Findings are one per source file and bug
   type, with the first line and a count, and the CWE as an alias. A report
   with analysis errors fails the scan.

## Consequences

`deny_code_severity` applies to JVM packages as it does to Python and
JavaScript. Classes that reference libraries the package does not bundle
are analyzed without them, so some flows are not followed. Like the other
analyzers', these detectors find risky calls, not proven exploitable flaws.
Android archives, ears and deeper nesting are not analyzed.
