# 0188: Static code analysis of JavaScript packages

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
ESLint 10.17.0 with eslint-plugin-security 4.2.1 on Node.js 26, stock npm,
stock Bandit 1.9.4 and stock curl. No Linux replay yet.

## Problem

Code analysis covered Python alone (ADR 0142), so JavaScript, the largest
package ecosystem, went unexamined: a JavaScript package under
`analyze_code` was recorded with no code findings. GOAL section 6 asks for
maintained engines, not a superficial scanner written to own every line.

## Decision

1. **A maintained engine and ruleset.** ESLint (MIT, OpenJS Foundation)
   parses JavaScript; eslint-plugin-security (Apache-2.0, eslint-community)
   supplies the security rules. Opengrep was considered, but its community
   ruleset is archived, so cratectl would have had to write and maintain
   the detection rules itself.
2. **Languages by policy.** `code_languages` lists what `analyze_code`
   covers: `python` (Bandit) and `javascript` (ESLint). It defaults to
   `["python"]`, so existing policies keep their behavior. The agent refuses
   to start without the pinned analyzer for each listed language.
3. **Pinned installation.** The agent carries ESLint's `package.json` and
   `package-lock.json` (80 packages, each with an npm integrity hash, none
   with install scripts). `cratectl eslint-manifest` writes them;
   `npm ci --ignore-scripts` installs them. The agent accepts the
   installation only if its lockfile is byte-identical and its ESLint and
   plugin versions match, and Node.js only if its SHA-256 matches
   `--node-sha256`.
4. **No execution.** The agent extracts `.js`, `.cjs` and `.mjs` files and
   `package.json` files, with the limits Python extraction has. It writes
   its own flat configuration per package, so nothing the package carries
   configures ESLint. Each file parses as Node.js would load it: `.mjs` as a
   module, `.cjs` as CommonJS, `.js` as the nearest `package.json`'s `type`
   says (CommonJS without one). Inline `eslint-disable` and configuration
   comments are ignored, so a publisher cannot silence findings. Bundled
   `node_modules` are analyzed. ESLint runs confined as the other analyzers
   are (ADR 0181).
5. **Findings.** eslint-plugin-security publishes no severities, so
   cratectl assigns them:

   | Rule | Severity | Confidence | CWE |
   | --- | --- | --- | --- |
   | detect-child-process (`exec()` with a non-literal command) | high | medium | CWE-78 |
   | detect-child-process (loading `child_process` alone) | low | low | CWE-78 |
   | detect-eval-with-expression | high | medium | CWE-95 |
   | detect-bidi-characters | high | high | CWE-451 |
   | detect-invisible-characters | high | medium | CWE-451 |
   | detect-non-literal-require | medium | low | CWE-829 |
   | detect-unsafe-regex | medium | medium | CWE-1333 |
   | detect-buffer-noassert | medium | medium | CWE-119 |
   | detect-no-csrf-before-method-override | medium | medium | CWE-352 |
   | detect-disable-mustache-escape | medium | high | CWE-79 |
   | detect-non-literal-regexp | low | low | CWE-1333 |
   | detect-new-buffer | low | medium | CWE-908 |
   | detect-pseudoRandomBytes | low | medium | CWE-338 |
   | detect-possible-timing-attacks | low | low | CWE-208 |
   | detect-non-literal-fs-filename | low | low | CWE-22 |

   detect-object-injection is not run: it reports nearly every computed
   property access. Findings are one per file and rule, with the first line
   and a count. A file ESLint cannot parse fails the scan, as with Bandit.

## Consequences

`deny_code_severity` now applies to JavaScript as it does to Python.
Packages with syntax ESLint's default parser does not accept (TypeScript or
Flow annotations in `.js` files) fail as unassessed rather than pass.
TypeScript sources and other languages are not analyzed. Like Bandit's,
these rules find risky calls, not proven exploitable flaws.
