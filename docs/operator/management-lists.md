# Management lists

Management lists, such as `/api/v1/repositories` and a repository's
artifacts, are paged:

- `limit` bounds how many items one page considers. Byte and work budgets
  may shorten a page, even to no items.
- Each page answers `items` and a `next` cursor. Pass `next` unchanged as
  `cursor`, with the same credential, endpoint and filters, until `next` is
  empty.
- Cursors are opaque and bound to the credential and the query. After key
  rotation or an invalid cursor, restart at the first page.

## Every page at once

`--all-pages` follows the cursors for you and writes one document with every
item and the number of pages read:

```bash
cratectl --url https://cratectl.example.test --token-file ./admin.token \
  --all-pages --path '/api/v1/repositories?limit=500&q=team-'
```

```json
{"items": [...], "pages": 3}
```

The pages together must fit within `--response-limit` (4 MiB by default).
Raise it for a larger list. A list that does not fit fails without
printing a partial result.

`--all-pages` reads with GET only, and only endpoints that answer `items`
and `next`. The credential list pages with `after=ID` instead (see
[credentials](credentials.md)), so follow it by hand. If a page is refused,
the command prints the server's answer and fails with its status and page
number.
