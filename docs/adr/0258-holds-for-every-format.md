# 0258. Hold cases and matters for files of every format

Status: accepted. Extends ADR 0029 and ADR 0030.

## Problem

Named hold cases, and matters that hold files of many repositories under a second
administrator's review, took only container images. An inquiry that covers a
Maven jar, an npm package and an image needed the single hold slot of each of the
first two, whose reason the next person could replace.

## Decision

A case or matter takes any file that the lifecycle knows: every stored file except
indexes and catalogs, which change with each publication. Groups hold no files of
their own. The protections were common to all formats already, because deletion,
restore, replacement, retention and purge read one definition of an active hold.
For container images the metadata is still not read, so a broken image can be
held.

## Consequences

- No schema changed. Earlier cases and matters are untouched.
- Each file is held on its own. Retention keeps the rest of its version, and a
  person can still delete it.
- The console's list of targets separates the repository from the path by a
  space, so a path with a space needs the API.
