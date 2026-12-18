# 0195: Static code analysis of Go modules

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
gosec 2.30.0 with the stock go command 1.27.5 and stock curl. gosec also ran
confined by Landlock on Linux ARM64 in a container. No native Linux replay
yet.

## Problem

Code analysis covered Python (ADR 0142), JavaScript (ADR 0188) and JVM
bytecode (ADR 0194). Go modules, which cratectl hosts and serves to the go
command, went unexamined.

## Decision

1. **A maintained engine.** gosec (Apache-2.0, securego) analyzes Go source
   with the syntax and type information the go command's package loader
   provides; it does not build or run the code. Its taint rules follow
   request data to commands, queries, files, hosts and templates. cratectl
   runs it as a separate program.
2. **Languages by policy.** `go` joins `code_languages`. The agent refuses
   to start without gosec and the go command, each matching its SHA-256.
3. **What is analyzed.** Go module archives (`MODULE/@v/VERSION.zip`),
   extracted with the limits other languages have and without `vendor`
   directories, which a dependent module does not build. The root is the
   module's `go.mod`. gosec runs offline: no proxy, checksum database,
   toolchain download or VCS, and no module cache, so the module's
   dependencies are not fetched. The module is analyzed as it builds for
   Linux/amd64, macOS/arm64 and Windows/amd64, so a file constrained to one
   of them is analyzed; findings from the three are merged.
4. **Unresolved dependencies.** A package whose imports cannot be resolved
   still gets gosec's syntax rules. Its SSA and taint rules need complete
   types, so they analyze only packages that import the standard library
   alone. Any Go error other than an unresolved import, such as a syntax
   error, a missing embedded file or a `go.mod` that needs a newer Go than
   the agent's, fails the scan, as does a module of which gosec analyzed no
   file, because unanalyzed code is not a clean result.
5. **No suppression by the publisher.** `#nosec` and `gosec:disable`
   annotations are ignored (`-nosec`), as Bandit's `# nosec`, ESLint's
   inline configuration and SpotBugs's annotations are.
6. **Rules and severities.** The agent runs a fixed rule set and assigns
   each rule's severity; a finding keeps gosec's confidence and CWE.

   | Severity | Rules |
   | --- | --- |
   | high | G116 Trojan Source characters; G408 stateful `ssh.PublicKeyCallback`; taint rules G701 SQL injection, G702 command injection, G703 path traversal, G704 SSRF, G708 template injection, G709 unsafe deserialization |
   | medium | G106 `ssh.InsecureIgnoreHostKey`; G108 profiling endpoint; G111 `http.Dir` traversal; G113 request smuggling; G119 header-leaking redirect policy; G121 cross-origin protection bypass; G123 TLS resumption bypass; G201, G202 SQL built by formatting or concatenation; G203 unescaped template data; G204 command from a variable; G305 archive extraction traversal; G401, G405, G406 weak hashes and ciphers; G402 TLS settings; G403 short RSA keys; G407 fixed IV or nonce; G705 XSS; G707 SMTP injection; G710 open redirect |
   | low | G102, G103, G107, G110, G112, G114, G117, G120, G122, G124, G125, G301, G302, G303, G304, G306, G307, G404, G501 to G507, G706 |

   G101 (hard-coded credentials, which gitleaks finds), G104, G109, G115,
   G118, G601 and G602, which report correctness rather than security, are
   not run. Findings are one per file and rule, with the first line and a
   count.

## Consequences

`deny_code_severity` applies to Go modules as it does to the other
languages. Without dependencies, taint analysis covers code paths within
standard-library-only packages; a flow through a third-party type is found
only by the syntax rules, at lower severity. cgo files, which build only
with a C toolchain, and files constrained to other platforms or custom
build tags are not analyzed. Like the other analyzers', these rules find
risky code, not proven exploitable flaws.
