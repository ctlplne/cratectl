# 0266. A full disk

Status: accepted.

## Problem

When the disk of the stored objects was full, every publication got `503
dependency_failure` with the advice to repeat it. A proxy blamed its source. Nothing
warned an operator before, and a database on the same disk could stop because uploads
had taken the last of it. A node with an object store kept every copy that it had ever
served until somebody set a tier schedule.

## Decision

1. An object that has no room is refused with `507 storage_full`, in the form that each
   client shows (ADR 0267). A proxy that could not keep a file says the same, and asks its
   source again two seconds later. Nothing of a refused object stays.
2. `cratectld serve --storage-reserve-bytes` keeps a part of the disk free, one GiB unless
   it is set. An upload that states its size is refused before it is read. Others look
   again every 4 MiB, because many uploads together can fill what each of them had room in.
3. Beside an object store the local files are copies. Before anything is refused, the
   oldest ones that the bucket confirms are removed, up to twice the reserve. A later read
   brings a copy back. So a small disk serves more than it holds.
4. Reading, deleting, purging and collecting need no room and go on.
5. The metrics give the free bytes, the size and the reserve of the disk.

## Consequences

- With the default a disk that has less than one GiB free takes no publications.
- A file larger than the disk of a node cannot be read through that node, because it is
  verified as a whole before it is served.
- Removing copies asks the bucket for each one, so a request can wait for up to 20 seconds
  on a disk that is full of small files.
