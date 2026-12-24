# 0248. cargo search through proxies and groups

Status: accepted. Follows ADR 0247, which did this for npm.

## Problem

`cargo search` through a proxy found only crates that somebody had fetched.

## Decision

1. **Setting.** A Cargo proxy with `cargo_search` passes a search on to
   `api/v1/crates` below that address. The address is the `api` of the
   upstream's `config.json`, for crates.io `https://crates.io/`. It has its own
   networks and credential, because it is often on another host than the index.
   Without it nothing changes, and the upstream does not see what people search
   for.
2. **What is sent.** The text and the page size. Redirects are refused.
3. **What is shown.** The proxy judges each result by its own state and asks the
   upstream nothing more. A crate with a current index is described from there.
   Any other is shown as the upstream describes it, unless the proxy requires
   review or that version is known here and denied or retired. Crates of which
   every version is yanked, and names and versions that Cargo could not install,
   are left out.
4. **Groups.** A crate is described by the member that a download would use, in
   the group's order. A name is left out while an earlier proxy that cannot be
   searched may own it.
5. **Members that are not available.** If the caller may not read a member, or it
   is suspended, a group serves nothing. Its search asks no upstream and returns
   nothing. This holds for npm as well, where ADR 0247 had returned an error.
6. **Failure.** If the upstream fails, so does the search.

## Consequences

- In a group whose first member is a searchable proxy, a stranger's crate with
  the name of a private one is shown, because a download would use it too. Put
  the hosted member first.
- If an earlier searchable proxy did not name a crate, a later member's is shown.
  With many results the earlier one may own the name all the same.
- Results are not cached.
