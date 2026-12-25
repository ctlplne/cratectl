# 0255. Write only journal records that the export can carry

Status: accepted. Extends ADR 0046.

## Problem

The journal export refused a record above 256 KiB, but nothing bounded a record
when it was written. The record of a release names every file. One release of
1,000 files with long paths was enough: from then on the tenant's history could
not be exported past it, and the audit list of the console ended there too. The
export must be complete, so skipping the record was no answer.

## Decision

1. A record may have 8 MiB. That holds the largest manifest of a release, 3 MiB,
   and the largest build record.
2. A change whose record would be larger is refused with 413
   `journal_record_limit`, in the transaction that would have made it.
3. A page of the export still has at most 2 MiB. A record that does not fit has a
   page of its own, of at most twice the record's bound and 4 KiB. A record is
   JSON, so inside a JSON string only its quotes and backslashes grow, to two
   bytes each.
4. The format of a page does not change. An older `cratectl` refuses a larger
   page, as the server did before.
5. The live audit list leaves out payloads above 1 MiB. It gives the record's
   size, actor, kind and time, which is what the console shows.
6. The offline verifier of a release accepts as many records as the exporter
   includes: 5,000. The build fails if the two differ.

## Consequences

- The export of a journal that was stuck works after the upgrade. Its records
  were complete and need no repair.
- Memory for one export page can reach some tens of MiB. The export is for
  administrators.
- Records above 8 MiB from an earlier version, if there are any, still stop the
  export with an explicit error.
