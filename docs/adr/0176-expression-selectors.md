# 0176: Content selector expressions

Status: accepted. Local macOS ARM64 evidence with stock Maven 3.10.0 and
real PostgreSQL. No Linux replay yet. No schema change: an expression is a
selector string with a `csel:` prefix, within the existing 1,024-byte
column.

## Problem

Path selectors (docs/operator/labels.md) grant an actor access to parts of
a restricted generic or Maven repository by directory or exact path. GOAL cites
Sonatype's format-aware content selectors. Those express grants by format,
path pattern and package coordinates, such as one Maven groupId, which
path prefixes cannot express for patterns or several groups at once.

## Decision

1. **A bounded subset of CSEL** in `internal/csel`:
   - quoted-string comparisons with `==`, `!=`, `=^` (starts with) and
     `=~`, an RE2 expression anchored to the whole value;
   - combined with `and`/`&&`, `or`/`||` and parentheses;
   - limits of 1,024 bytes, 32 comparisons, nesting 8 deep and 256-byte
     patterns.

   RE2 keeps matching linear, so an expression cannot be made slow.
2. **Attributes.** `format`, `path` (with a leading `/`, as Nexus writes
   it), and Maven's `coordinate.groupId`, `coordinate.artifactId` and
   `coordinate.version`. The coordinates are read from version-directory
   paths, including timestamped snapshots, and from `maven-metadata.xml`.
   Unknown attributes are refused when the selector is set.
3. **Fail closed.** A comparison of an attribute the path lacks is false
   whatever its operator, so `coordinate.groupId != "x"` grants nothing on a
   path without coordinates. An expression that does not parse grants
   nothing.
4. **Same scope as path selectors.** Expressions apply to path-addressed
   `/r/` requests on restricted repositories, read or write as each selector
   says. Listings, search and other protocols stay hidden from a selected
   actor.

## Consequences

- Format names are cratectl's (`maven`, not Nexus's `maven2`).
- Coordinates for other formats wait on their path-addressed protocols.
  npm, PyPI and the rest are served by their native protocols, where
  selectors do not apply.
