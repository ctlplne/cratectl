# 0247. npm search through proxies and groups

Status: accepted. Follows ADR 0216, which did this for NuGet.

## Problem

`npm search` through a proxy found only packages that somebody had fetched. A
new package could not be found, only guessed.

## Decision

1. **Setting.** An npm proxy with `npm_search` passes a search on to the
   `-/v1/search` address of its upstream, with its credential. It is off by
   default, because the upstream then sees what people search for.
2. **What is sent.** The text, the size and the offset, and nothing else that the
   client added. Redirects are refused.
3. **What is shown.** The proxy judges each result by its own state and asks the
   upstream nothing more. A package with a current catalog is described from
   there, or from its stored archive. Any other is shown as the upstream
   describes it, unless the proxy requires review or that version is known here
   and denied or retired. Names and versions that no npm client could install are
   left out.
4. **Groups.** A group searches its members in order and judges each name by its
   own rules. The upstream's description is never shown for a name that a hosted
   member has. At most 100 results are assembled.
5. **Failure.** If the upstream fails, so does the search. For a member that the
   caller may not read, see ADR 0248.

## Consequences

- In a group without `protect_hosted_names`, a private package is left out while
  the proxy's catalog of its name is unknown, because the group cannot tell yet
  whose version would win. This was so before.
- The upstream names its newest version. A rule on the age or signature of
  packages can still make the client install another one.
- Results are not cached.
