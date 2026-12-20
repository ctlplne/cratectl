# 0206: Python metadata without descriptions, and upload times

Status: accepted. Local macOS ARM64 evidence with stock uv 0.14.0, Poetry
2.5.3 and pip 26.2.2; Linux replay pending.

## Problem

GOAL section 6 names uv and Poetry beside pip and twine for Python. No
journey ran them, and running them exposed two faults.

1. **Metadata without a description.** Core metadata is an email message
   whose body, the description, is optional. For a project without a
   readme, uv's build backend and poetry-core write the headers alone, so
   the wheel's METADATA or the sdist's PKG-INFO ends with the file rather
   than with a blank line. cratectl read those headers with a parser that
   reports the missing blank line as an error. Every such upload was
   refused as `python_archive_mismatch`, and hosted search would have
   treated such metadata as unvalidated (DEFECT.0214).
2. **Upload times.** The JSON simple index declared API version 1.1 when it
   knew every file's size. PEP 700 makes a `versions` key mandatory at 1.1,
   and cratectl never served `upload-time`. With a cutoff, uv's
   `--exclude-newer` found no version of any project in a cratectl
   repository, and pip's `--uploaded-prior-to` refused the index outright
   (DEFECT.0215).

## Decision

1. **Headers alone are complete.** At upload and in search, the end of the
   metadata may end its headers, as a blank line does. Exactly one Name,
   Version and Metadata-Version are still required, and they must match
   the filename and the upload as before.
2. **Versions.** Each JSON project page lists `versions`: the versions its
   listed files carry, at every API version.
3. **Upload times.** Each listed file carries `upload-time` in PEP 700's
   format (UTC, to the microsecond):
   - a hosted file by its upload to the repository, a replica's copy by its
     arrival there;
   - a proxy's file by the upstream's upload time, recorded with its
     source descriptor when the catalog was read (ADR 0173), whether or not
     its bytes are cached;
   - a group's file by the member that answers for it.

   A file the upstream did not date stays undated. The HTML page is
   unchanged, as PEP 700 adds nothing to it.
4. **Not a cratectl policy.** The times let the clients' own cutoffs work.
   cratectl's maturity hold (`vulnerability_policy.min_age_seconds`)
   remains the governed control.

## Consequences

- Distributions built by uv and Poetry publish, and uv's and pip's
  cutoffs work against hosted, group and proxy repositories.
- A JSON project page grows by about 40 bytes a file, within the existing
  metadata budget (`--native-metadata-bytes`). Its bytes and ETag change
  once.
- Evidence: `TestPyPIRepositoriesWithStockUVAndPoetry`. Against the parent
  commit, both uv and Poetry uploads were refused. With readmes added so
  that uploads succeed, uv's cutoff found no version of greeter and pip
  reported that the index provides no upload-time metadata.
