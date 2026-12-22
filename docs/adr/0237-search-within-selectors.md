# 0237. Search the paths a selector grants

Status: accepted. Amends ADR 0176 and ADR 0236, which kept search closed to
an actor that has only selectors.

## Problem

An actor that may read `com/acme/` in a restricted repository could download
from it but had to know every path. GOAL asks for search across authorized
content.

## Decision

Tenant search and package search return a restricted repository's artifacts
that the caller's path selectors name, under the repository's other rules.
This applies where a stored path is the path a request names: generic and
Maven repositories, and hosted npm repositories.

The query itself applies the selectors. Rows are never removed afterwards for
this reason, because a page with fewer results and a cursor would tell that
hidden artifacts match.

A caller without a path selector runs the query that search always ran, so
large tenants pay nothing for this. The speed of a selected caller's search in
a large tenant has not been measured apart.

Expression selectors admit nothing in search. They are evaluated outside the
database, where that promise cannot be kept.

## Consequences

A search result names the repository and the selected path, which the actor
could already read. Repository listings, artifact pages and each format's own
search stay closed. No schema change is needed.
