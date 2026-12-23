# See who downloaded what

cratectl records every download of a stored file, in every format. A record says
which repository's file it was, the exact SHA-256 digest, who asked, and on which
UTC day, with a count and the first and last time.

```sh
cratectl --config /private/client.json --path \
  '/api/v1/downloads?repository=releases&from=2026-12-01&limit=100'
```

Filter by `repository`, `path`, `digest`, `actor`, `from` and `to`. Pass `next` from
a page as `cursor`, with the same filters. Tenant administrators only.

Readers of a repository can see how often one of its files was downloaded:

```sh
cratectl --config /private/client.json --path \
  '/api/v1/repositories/releases/downloads?path=app/1.0/app.jar'
```

`recorded_since` says when recording began for your tenant. Earlier downloads are
unknown.

## What counts

- A transfer that starts at the first byte counts once. A client that asks through
  a group counts for the repository that holds the file.
- Reading only headers, resuming a transfer, being told a file is unchanged, and
  being refused do not count.
- Indexes that cratectl builds for a request, such as an npm packument, are not
  stored files and do not count. The packages they name do.
- A replica or proxy in another installation counts as the credential it uses.
- A transfer counts when it starts. The client may still have broken it off.

## Settings

A server gathers records and writes them every five seconds, and once more when it
is asked to stop. `--download-log-rows` (10000) bounds what it gathers. When that is
full, the next download writes the batch itself. If the database does not accept it,
the download is refused with 503 `download_log_unavailable`.

A server that is killed loses what it had not written yet. If you may not lose any,
start it with `--download-log-direct`: each record is then written before its first
byte is sent, at the price of one database transaction per download.

`--download-record-days` (90) is how long daily records are kept. Totals stay.

Retention can keep versions that are [still being downloaded](retention.md).
