# 0249. Go proxies

Status: accepted. Completes ADR 0045, which built the checks and kept the proxy
closed until stock clients had shown that they work.

## Problem

A Go repository could hold a team's own modules and group them. It could not
fetch anybody else's, although the code that fetches and checks them existed.

## Decision

1. **Creation.** A `go` repository can be a proxy. `upstream` is a module proxy,
   for example `https://proxy.golang.org/`.
2. **Checksums are explicit.** A proxy names a checksum database in
   `go_checksum_authority` and sets `cache.require_checksum`, or does neither.
   One without the other is refused. No database is assumed.
3. **An authority stays.** It can be replaced, but a settings change cannot
   remove it. Otherwise a database that was blocked after a proven fork could be
   escaped by serving unchecked modules under the same name.
4. **What is fetched.** The first request for any file of a version fetches its
   `.info`, `.mod` and `.zip`, checks them together and stores all three or none.
5. **The relay.** The go command asks its proxy for the checksum database at
   `sumdb/NAME/`. A proxy relays the database it names, and a group that of its
   first proxy that names it. Only `latest`, `lookup/` and hash tiles are passed
   on. Answers are bounded and not stored. The command verifies them itself, so
   it need not trust cratectl.
6. **Large archives.** `proxy.golang.org` redirects them to a signed address at
   its storage. A Go proxy follows a redirect only into a `download_sources`
   entry that has `allow_signed_query`.
7. **Versions from before modules.** Their archive has no `go.mod`. It is
   admitted only with the one-line `go.mod` that every proxy derives from the
   path. Hosted versions still need their own.
8. **Waiting.** The go command sends dozens of requests at once and takes a 503
   for a final answer. Requests below `/go/` therefore queue for a slot for up
   to a minute, at most eight per transfer slot. Other clients retry, and are
   refused as before.
9. **Groups.** Hosted repositories and proxies can be mixed. The first member
   that has a version owns it, as before.

## Consequences

- A go command that reaches nothing but cratectl can build, and still checks
  every public module itself.
- Reading only a module's `go.mod`, as the command does for large graphs, makes
  the proxy fetch its archive as well. The first resolution of a large graph is
  much slower and stores far more than it would directly. Hugo 0.140 took 25
  seconds directly and more than four minutes through the proxy, which had then
  stored 1.3 GB. Serving a verified `go.mod` by itself is the next step.
- A version that is no longer fresh is fetched whole, archive included, although
  its content cannot have changed. A cheaper check is left for later.
- Without an authority, the first content that the source sends is kept. The go
  command then checks it only if it reaches a checksum database by itself.
- During an outage of the database, a module that is already stored is served.
  A build without a `go.sum` entry for it fails, because the relay has no answer.
- Modules above a `--go-module` budget are refused as `go_module_budget`. The
  default for expanded bytes is now 512 MiB, just above the 500 MiB that the go
  command itself allows, instead of 256 MiB.
- Private names must stay in `GONOSUMDB`. Otherwise the command sends them to
  the relay, which passes them to the database.
