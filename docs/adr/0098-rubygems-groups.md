# 0098: Serve ordered RubyGems groups by gem-name ownership

Status: accepted. Local macOS ARM64 evidence with stock RubyGems 4.1.0 and
Bundler 4.1.0 on Ruby 4.0.10, and RubyGems 3.0.3 and Bundler 1.17.2 on Ruby
2.6.10; no Linux replay yet.

## Problem

GOAL requires RubyGems groups (FMT.RUBYGEMS.GROUP). A group gives `gem` and
Bundler one source over several hosted repositories. Clients resolve a gem
by name from one info file and build archive URLs themselves from the file
name. If releases of one name came from several members, a lower member
could add or replace releases of a gem another team owns. A group also must
not widen anyone's access.

## Decision

1. **Members.** A RubyGems group's members are 1–32 hosted RubyGems
   repositories or RubyGems proxies (ADR 0097), read in order. Groups and
   other formats are refused as members. Each member is read with the
   requester's own grant, so a restricted member stays restricted through
   the group.
2. **Ownership.** A gem name belongs to its explicit namespace owner
   (`NAME/`), or else to the first hosted member that holds any archive of it,
   whatever its state. A denied, unreviewed or deleted release still holds
   the name, so the group never falls through to a lower member's different
   bytes.
3. **Indexes.** The group serves the hosted read surface: `versions`,
   `names`, `info/NAME`, the dependency API and the Marshal specs indexes.
   Each lists only the owner's consumable releases. Denials, lifecycle
   deletion and the group's and the owner's review policy apply. The
   `versions` line for a gem carries the MD5 of the group's own info file.
   A name with no consumable release is absent, and its info file answers
   `404`.
4. **Downloads.** `gems/FULL_NAME.gem` and its generated gemspec are read
   only from the owner of the gem name. A file name with `-` in the gem name
   can be read several ways; the first reading whose owner holds an archive
   of exactly that name wins. A release only a lower member holds answers
   `404`. Downloads are admitted again with the group's revision, so group
   and member review, decisions and grants are checked on every read.
5. **Read-only.** A group refuses `gem push` and `gem yank` with `405`;
   push to a hosted member.
6. **Proxy members.** A proxy member answers for a gem name only when no
   hosted member owns it and its namespace owner, if any, is that proxy, so
   a remote never shadows a private gem whatever the member order. Its info
   file, dependency API entries, gemspecs and downloads come from the first
   proxy member whose upstream lists the name, under the group's review as
   well as the proxy's policy. A group with any proxy member answers its
   source root, so RubyGems reads the compact index. Its `versions` index
   is the first proxy member's upstream index, then each later proxy
   member's lines, keeping only names that proxy may answer and no earlier
   proxy listed, then the hosted members' lines: Bundler 2.4 fetches info
   files only for names `versions` lists. The index is generated twice per
   request, once for its length and MD5 ETag and once to send, so an upstream
   index of up to 64 MiB never sits in memory; it is always sent whole.

## Consequences

- Ownership is by whole gem name, so two members cannot contribute different
  releases of one gem.
- Like a hosted repository, a group of hosted members does not answer its
  source root, so RubyGems 3.4 resolves through the Marshal specs indexes,
  which a group serves. Those indexes and `names` list only gems the hosted
  members hold.
- A proxy member's `versions` lines advertise upstream releases that policy
  may withhold; such a release is absent from `info/NAME` and fails closed
  on download.
- Clients download a group's merged index whole on every refresh.
- Replication is ADR 0109.
