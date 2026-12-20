# 0224: Migrate Pulp gem repositories

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(pulpcore 3.126.0, pulp_gem 0.9.0) and stock RubyGems; Linux replay
pending.

## Problem

`cratectl migrate-pulp` moved file, RPM, Python, container, Debian and
Maven content (ADRs 0138, 0200, 0222 and 0223). MIGRATE.PULP also names
Pulp's gem content. cratectl accepts a gem only through the RubyGems push
API, which reads the gem's specification and stores it at
`gems/NAME-VERSION[-PLATFORM].gem`.

## Decision

1. **Inventory.** A Pulp `gem` repository maps to a cratectl `rubygems`
   repository. Its latest version's gems are listed through the content
   API, each with its SHA-256 and the artifact Pulp keeps at
   `gems/FILE.gem`. That path, where cratectl also stores the gem, is the
   gem's inventory path. A gem whose content names no such file, or more
   than one, is refused.
2. **Download.** A gem downloads from the distribution serving the
   repository's publication. As for Debian packages, a publication of an
   older repository version is refused.
3. **Publication.** Each gem is pushed to the repository's RubyGems push
   API. cratectl reads its specification, and the importer checks that
   cratectl stored the verified SHA-256.

## Consequences

- Stock gem installs migrated gems and their dependencies from cratectl.
- Pulp's npm content follows in ADR 0225; its ansible and Hugging Face
  content remain to be migrated.
