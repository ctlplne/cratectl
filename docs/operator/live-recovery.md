# Back up a running installation and restore it

An installation keeps its state in three places. A backup needs all three:

| What | Where | How it changes |
| --- | --- | --- |
| Metadata: repositories, policies, credentials' digests, the journal, jobs | PostgreSQL 16 | in transactions |
| The bytes of every file | the object folder (`--objects`), and the bucket if one is configured | a file never changes once it has its name |
| Keys and configuration: the pagination key, TLS files, `--object-store-config` with its key files, worker identities, upstream credentials | files of the operator | when the operator changes them |

Because stored bytes never change, one rule makes the parts fit together: **copy the
objects after the moment that the database can return to**. A copy that is too new holds
bytes that no record names. They do no harm, and the [inventory](storage-inventory.md) lists
them. A copy that is too old lacks bytes that a record names, and reading those files fails.

Stop scheduled [purges and reclamation](storage-inventory.md#collect-retired-content), or keep
every object copy for as long as you keep the database backup that goes with it. Otherwise
an older database can name bytes that were removed since.

The cold procedure for a stopped installation is in [cold recovery](cold-recovery.md).

## Prepare the database

Archive the write-ahead log to a different disk or machine. PostgreSQL's
[continuous archiving](https://www.postgresql.org/docs/16/continuous-archiving.html) describes the settings:

```
wal_level = replica
archive_mode = on
archive_command = 'test ! -f "/backup/wal/%f" && cp "%p" "/backup/wal/%f"'
```

An archive receives the log in segments of 16 MB. After the loss of the disk, whatever was
in the last unfinished segment is gone. `archive_timeout = 60` bounds that to about a minute.

To lose nothing that cratectl acknowledged, receive the log as it is written, and let a
transaction commit only once the copy has it:

```sh
pg_receivewal --slot=log_copy --create-slot
PGAPPNAME=log_copy pg_receivewal --directory=/backup/wal --slot=log_copy --synchronous
psql -c "ALTER SYSTEM SET synchronous_standby_names = 'log_copy'" -c "SELECT pg_reload_conf()"
```

Publications then wait for the second place, and stop while it cannot be reached. Run it
under a supervisor.

## Take a backup while people work

```sh
pg_basebackup --pgdata="/backup/base-$DAY" --wal-method=stream --checkpoint=fast --manifest-checksums=SHA256
pg_verifybackup "/backup/base-$DAY"
rsync --archive --exclude=staged/ /srv/cratectl/objects/ /backup/objects/
```

Repeat the copy of the objects often. It copies only new files, and one small file per
tenant that changes, `journal-checkpoints`. If a bucket holds every
object ([object store](object-store.md)), the bucket is that copy, and versioning protects it
from later mistakes.

Keep the head of the journal somewhere else, signed if you can. After a restore it shows
that nothing was altered:

```sh
cratectl --config /private/admin.json --path /api/v1/audit/checkpoint --raw-response > checkpoint.json
```

## Return to a moment

Before a risky change, name the moment, and copy the objects once more afterwards:

```sh
psql -c "SELECT pg_create_restore_point('before_the_migration')"
```

To go back, stop the servers and workers, put the base backup in place of the lost data
folder, and tell PostgreSQL where to stop:

```
restore_command = 'cp "/backup/wal/%f" "%p"'
recovery_target_name = 'before_the_migration'
recovery_target_action = 'promote'
```

Use `recovery_target_time` for a time instead of a name, and leave the target out to get the
newest state. With `pg_receivewal`, the segment that it was writing ends in `.partial`:

```
restore_command = 'cp "/backup/wal/%f" "%p" || cp "/backup/wal/%f.partial" "%p"'
```

Create the empty file `recovery.signal` in the data folder and start PostgreSQL. If the
recovery is interrupted, start it again. Copy the objects back in any order, and again if that
is interrupted. Then start the servers and workers with the same keys.

## Check the result

1. Compare `/api/v1/audit/checkpoint` with the head that you kept, or
   [export and verify the journal](../journal-export.md) up to it.
2. Start an [integrity sweep](integrity-sweeps.md) of each repository. It reads every byte again.
   `verified` for all means that the objects fit the database. `missing` means that the copy
   of the objects is older than the database. Copy the rest, or publish the file again: the
   same bytes at the same path fill the gap.
3. Take an [inventory](storage-inventory.md) to see bytes that no record names. Files that were
   published after the moment are among them. Reclamation finds in `journal-checkpoints`
   that the journal went back, and leaves those bytes alone
   ([ADR 0079](../adr/0079-cas-reclamation-metadata-restore-fence.md)).

What was done after the moment is gone, also a revoked credential or a withdrawn grant.
Revoke and withdraw them again before you let people in.

## Without the keys

- Without the pagination key, open pages of lists and links to downloads stop working.
  Create a new key. Nothing else depends on it.
- Without the key files of an encrypted bucket, the bucket's copies cannot be read, and
  servers that name those keys do not start. If the configuration names only newer keys,
  the older objects answer `503 encryption_key_missing`, and the log names the key. Local copies are not encrypted by them. Back the
  key files up apart from the bucket.
