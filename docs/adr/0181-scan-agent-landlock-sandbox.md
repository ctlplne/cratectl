# 0181: The scan agent confines its analyzers with Landlock

Status: accepted. Evidence from Linux kernel 7.0 (Landlock ABI 8, arm64) in
a container: unit tests of the launcher, and stock syft 1.57.2, osv-scanner
2.7.1 and gitleaks 8.30.1 run under it. No Linux CI replay yet. No schema
change.

## Problem

GOAL section 7 asks for maintained scanning engines in sandboxed workers.
The scan agent already runs outside the registry. It gives each analyzer a
separate process, an empty environment, a private temporary directory,
offline flags, and time and output limits. Those are conventions the
analyzer is trusted to keep. Analyzers parse untrusted package bytes. A
parser flaw could let a package read the agent's credential file or other
data on the host, then send it out or plant it in its findings.

## Decision

1. **Landlock on Linux.** Every analyzer the agent runs (osv-scanner,
   syft, gitleaks, govulncheck and Bandit) goes through a launcher: the
   agent re-executes its own binary as `cratectl __scan-sandbox SPEC --
   PROGRAM ARGS`. The launcher sets `no_new_privs`, restricts itself with a
   Landlock ruleset and executes the analyzer, which inherits the
   restriction. Landlock needs no privileges and confines root too.
2. **What an analyzer may touch.**
   - Read and execute: system directories (`/usr`, `/lib`, `/bin`, `/etc`
     and similar), its own installation, and, for a script such as Bandit,
     its virtual environment and its interpreter's installation.
   - Read: the agent's staged inputs, such as the snapshot's databases.
   - Write: only its private work directory and `/dev/null`.
   - Nothing else on the filesystem. The agent's home and credential files
     are outside these paths.
   - No TCP bind or connect (ABI 4 and later), no signals or abstract Unix
     sockets outside the sandbox (ABI 6 and later), and no UDP where the
     kernel can restrict it.
3. **osv-scanner lists directory names.** Its filesystem layer opens `/`
   and walks down to its input. So it may list directory entries beneath
   `/`, but not read file contents outside the paths above. Landlock cannot
   grant listing of one directory without the ones beneath it.
4. **Modes.** `--sandbox auto` (the default) confines analyzers where
   Linux offers Landlock. `required` refuses to run without it, and `off`
   runs them unconfined. Each scan result's isolation records the
   Landlock ABI and what was restricted.

## Consequences

- Kernels without Landlock (before 5.13, or with it disabled) run
  analyzers unconfined under `auto`; `required` makes that a failure.
- Kernels before Landlock ABI 4 confine files only; current kernels do not
  yet restrict UDP, so a compromised analyzer could still send datagrams
  such as DNS queries. The isolation text states which restrictions held.
- Analyzers installed on a filesystem that Landlock cannot label (such as
  some host-shared mounts) cannot be executed under the sandbox. Install
  them on a local filesystem, or run with `--sandbox off`.
- macOS and Windows hosts run analyzers without an OS sandbox.
