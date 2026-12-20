# 0219: A hosted Cargo registry's legacy git index

Status: accepted. Local macOS ARM64 evidence with stock cargo 1.100.0 and
git 2.54.0; Linux replay pending.

## Problem

Before sparse indexes, Cargo read a registry's index by fetching a git
repository, and it still does for a registry whose index URL has no
`sparse+` prefix. cratectl served only the sparse index, so a Cargo
configuration naming a git index could not use it: the legacy git discovery
the Cargo rows name as remaining.

## Decision

1. **Where.** A hosted Cargo repository serves its index as a git
   repository at `/cargo/REPO/index.git`, over git's smart HTTP protocol
   (upload-pack, protocol v0): `info/refs?service=git-upload-pack`
   advertises `HEAD` and `refs/heads/master`, and `git-upload-pack` answers
   with the pack. It is read-only; publication stays the registry API.
2. **What.** For each request the index is built as one commit from the
   files the sparse index serves the caller: `config.json`, naming the
   download template and API with `auth-required`, and each crate's index
   file at its index path, under the same grants, review, denial and
   lifecycle. The commit has no parent and a fixed author and time, so the
   same index is always the same commit, and nothing is stored. A client
   that asks for a commit no longer current is told so and fetches again.
   An index of more than 10,000 crates or 64 MiB is refused.
3. **Credentials.** git sends Basic credentials; for `index.git` the token
   is the password. Elsewhere Cargo's own token header is unchanged. A
   fetch is a read, so readers may fetch.
4. **Publication** accepts a dependency on this registry that names either
   of its index URLs, sparse or git, as cargo records the index the
   publisher configured.

## Consequences

- Stock cargo publishes to and fetches from a hosted registry configured
  with its git index, through `cargo publish`'s wait for the index too.
- With a private certificate authority, Cargo fetches git through its curl
  transport, which answers no authentication challenge: configure
  `net.git-fetch-with-cli = true` and git's own trust (`http.sslCAInfo`),
  as Cargo documents for authenticated git registries. With the authority
  in the system's trust, Cargo's built-in git fetches with a credential
  helper.
- Proxies and groups serve only sparse indexes.
- Each fetch rebuilds the index, and every fetch receives the whole index:
  no deltas against a client's copy.
- Evidence: `TestCargoGitIndexWithStockCargo` and
  `TestSnapshotMatchesGit`. Against the parent commit git's credentials were
  refused for the index URL and cargo could not fetch it.
