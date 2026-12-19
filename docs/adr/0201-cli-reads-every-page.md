# 0201: The CLI reads every page of a management list

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL; no Linux
replay yet.

## Problem

Management lists are paged. Each page is bounded by `limit` and by byte
and work budgets, and the next page is reached through an opaque `cursor`.
The cursor encrypts a hidden scan position and is bound to the credential,
the endpoint and the filters. The CLI returned one page, so operators
scripted the cursor loop themselves (UX.CLI asks for full management
pagination).

## Decision

1. `cratectl --all-pages` reads a list endpoint with GET. It follows each
   page's `next` with `cursor`, keeping the same credential and query, and
   continues while pages come back empty, as the API asks.
2. It writes one document, `{"items": [...], "pages": N}`, holding every
   page's items in order. The pages together stay within
   `--response-limit`; beyond it the command fails instead of writing a
   partial list.
3. A response that is not a list page (an `items` array with a `next`
   cursor) is refused. A refused page is written as the server sent it, and
   the command fails with its status and page number. A cursor that repeats
   is refused, and at most 100,000 pages are read.
4. `--all-pages` takes no body, upload or token output, and no other method.

## Consequences

Scripts get a complete list in one call, under the same authorization and
budgets as single pages. Endpoints that page differently are refused rather
than guessed at. The credential list pages with `after=ID` and lists under
`credentials`, so it is one of them.

## Evidence

`TestCLIReadsEveryPageOfAManagementList` runs the candidate CLI against a
real server and PostgreSQL. It reads seven searched repositories two at a
time, each exactly once with the search kept on every page, and passes under
the race detector. It also checks that the CLI refuses a single resource,
another method, a list over `--response-limit` and a tampered cursor (with
HTTP 400 on page 1). A build that stopped after the first page failed it.
Unit tests cover cursor following, empty pages, error pages, the limit and
a repeated cursor.
