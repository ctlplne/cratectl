# 0264. A tenant can leave with everything it has

Status: accepted.

## Problem

People must be able to take their packages, and what is known about them, out of
cratectl without its help and in a form that is described. Replication copies single
repositories into another cratectl, release bundles carry single releases, and the
journal has an export of its own. Nothing took out a whole tenant.

## Decision

1. `cratectl export` makes a folder: every file once under its SHA-256, every record of
   the tenant as a line of JSON, and the journal. `cratectl export-verify` checks all of
   it without a server.
2. The records are the rows of the tenant's tables, read in one snapshot. The kinds are
   not chosen one by one: a table is in the export unless the source names it with a
   reason. A test compares both lists with the schema and with the guide, so a new table
   cannot be forgotten.
3. Credentials do not leave. Their digests, the leases of running work and the answers
   kept for repeated requests are in tables that are left out. Settings name
   credentials of sources by reference, as they do in the server.
4. Policy holds for an export as for a download. Files that nobody may have, that wait for
   a review or that were deleted stay behind and are listed. Their records are there. The
   server decides, and says for each path whether people could have the file there.
5. An export begins with an entry in the journal that names the account. Files can be
   read only with the number of that entry, by the same account, for a week. So nobody
   takes files this way without a trace. They are not in the list of downloads, because
   an export at night would make every version look used and keep retention from it.
6. The first line of the records names the head of the journal at the snapshot. The
   journal is exported up to there and verified as one chain, so the records can be
   compared with what happened.
7. A run writes beside what is there and changes the names at its end, with `export.json`
   last. An earlier export stays complete until then. A broken connection, a restart of
   the server or a killed client costs only the bytes that had not arrived. A damaged file
   in storage does not keep the others from leaving; the export then ends with an error
   that names it.
8. `--tree` gives the files their own paths by hard links. Images become OCI layouts,
   which container tools read from a folder.
9. The command takes a new folder or one of its own, and never writes among other files.
   Names in the records cannot lead out of it.

## Consequences

- The records have the form of the tables of one schema version, which the header names.
  A later version of cratectl may add fields and kinds.
- Reading the records holds one database connection and one snapshot. A tenant reads one
  export at a time, a node serves four, each part may take two minutes and all of it an
  hour.
- Bringing an export into another cratectl is not automatic. Publish the files with their
  own clients, or replicate the repositories.
- The command needs hard links and folder locks, and so Linux or macOS.
