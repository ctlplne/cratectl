# 0240. Download records

Status: accepted. Adds migration 23.

## Problem

GOAL.md section 16 asks which exact artifact was served, from which source, to
which identity, and for retention and batching of high-volume download records.
cratectl journaled changes but not downloads. Nobody could see who had fetched a
file later found to be bad, and retention could not tell a used version from an
unused one.

## Decision

1. Every stored file leaves the server at one place, after the last policy check.
   A transfer from the first byte is counted there.
2. A record is one row for each repository, path, digest, actor and UTC day, with
   a count and the first and last time. Rows grow with what is used and by whom,
   not with traffic. They end after 90 days by default. A total for each file stays.
3. A server gathers rows in memory, at most 10,000, and writes them every five
   seconds in one transaction per tenant. When there is no room, the download that
   needs a row writes the batch first. If that fails, the download is refused. So
   completeness never depends on an unbounded buffer.
4. Recording takes no tenant write lock. Rows are written in one order, so servers
   do not block each other for long.
5. `--download-log-direct` writes each record before the first byte.
6. Download records are not part of the audit journal. The journal holds changes
   and decisions, and its chain would grow with traffic.
7. Retention gains `min_idle_seconds`. Idle time starts when recording began for
   the tenant, never earlier. A run checks again when it retires each version.
8. Hugging Face listings report and sort by downloads: the last 30 days of each
   repository's most downloaded file.

## Consequences

- A killed server loses at most five seconds of records unless it writes directly.
- The time of a download is the server's clock.
- A server of the previous release that still runs during a rolling upgrade does
  not record. Finish the upgrade before you create a policy with an idle time.
- Listings for administrators name who downloaded what. Readers see counts only.
