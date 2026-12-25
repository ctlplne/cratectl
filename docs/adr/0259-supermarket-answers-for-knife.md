# 0259. Supermarket answers that knife can follow

Status: accepted. Extends ADR 0118 and ADR 0131.

## Problem

A Chef repository answered the search and the page of one cookbook, "as knife
supermarket search and show read them". Stock knife had never read them. Its
search asks for 9,999,999 results and was refused, `knife supermarket list` got
404, and `download` and `install` got 401: knife keeps the credential in the
address of the Supermarket and then follows the addresses in the answers as they
are, without it. Groups and proxies answered none of these pages.

## Decision

1. Hosted repositories, groups and proxies answer the search, the list and the
   page of one cookbook, for the cookbooks that their `universe` offers the same
   reader. A proxy has no descriptions, because its source's `universe` has none.
2. A page holds as many results as were asked for, within the budget for metadata.
   Beyond the budget the request fails. A cut answer would look complete to knife,
   which reads no second page.
3. `latest_version` and `file` are links sealed to the tenant, the credential, the
   repository and the path, valid for five minutes, as for Terraform and Git LFS.
   Whoever follows one gets what the credential may read at that moment: a
   denial, a withdrawn grant and a revoked credential end it at once.
4. Orders other than by name, and lists by owner, are refused with a reason.

## Consequences

- Berkshelf reads `file` too and keeps working. It sends its credential, which the
  link does not need.
- `knife supermarket share` and `unshare` stay unsupported. They sign with the
  private key of a Chef user, and cratectl has no register of such keys. Publish
  with curl.
- What knife prints for `show` contains a link that works for five minutes.
