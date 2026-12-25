# Disk space

A registry grows. This page says what happens when the disk of the stored objects fills
up, how to see it coming, and how to make room (ADR 0266).

## What happens

- A publication or a proxy's fetch that has no room is refused with `507 storage_full`.
  The client shows the reason. Nothing of the refused file stays, and the same request
  works as soon as there is room.
- Everything that is stored can still be downloaded, also after a restart.
- Deleting, purging and collecting work, because they need no room.

`cratectld serve` leaves one GiB of the disk free, so that a database on the same disk
and the work of making room can go on. Change that with `--storage-reserve-bytes`. With 0
the whole disk is used.

## See it coming

The [metrics](metrics.md) of every server give the free bytes and the size of its disk:

```yaml
      - alert: CratectlDiskFillsUp
        expr: cratectl_storage_free_bytes < 0.15 * cratectl_storage_total_bytes
        for: 10m
      - alert: CratectlDiskFull
        expr: cratectl_storage_free_bytes <= cratectl_storage_reserve_bytes
```

[Quotas](quotas.md) keep one repository from taking the room of the others.

## Make room

1. Retire what nobody needs: with a [retention policy](retention.md), on a
   [schedule](scheduled-retention.md), or by hand. Retired files can be restored, so they
   still take their space.
2. Purge the retired files. That cannot be undone.
3. [Collect](storage-inventory.md) the objects that nothing names any more. This gives the
   space back. Files that releases name, and files under a hold, stay.

Or add disk: stop the server, move the directory of the objects to a larger disk with its
permissions, and start the server with the new `--objects`.

## With an object store

The bucket holds every object, and the local files are copies. When the disk runs short,
the server removes the oldest copies that the bucket confirms and goes on. A later
download brings a copy back. A [tier schedule](object-store.md) does the same ahead of
time. Give a node more disk than its largest file, because a file is checked as a whole
before it is served.
