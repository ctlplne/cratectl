# 0246. Groups can protect the names their hosted members publish

Status: accepted. Extends ADR 0003.

## Problem

npm, PyPI, Maven and Go groups merge the versions of a package from all their
members, and an OCI group looks for a tag in each. A stranger who publishes a
higher version of a private name at the public source reaches every build that
asks for the newest one. `namespace_owners` prevents this, but only for names
that an administrator thought of.

## Decision

1. **Setting.** A group of one of these formats accepts `protect_hosted_names`.
   It is off by default, because some groups mix a fork with older public
   versions of the same name on purpose.
2. **Rule.** If a hosted member has published a name, only the hosted members
   answer for it. This covers versions, exact files, tags, digests, search and
   addresses that a client kept from another group.
3. **What holds a name.** Any stored version, also one that was retired, denied
   or purged. Removing a private package must not hand its name to a stranger.
   For Maven the name is the group and artifact; a shared group ID holds nothing.
   An OCI image holds its name by a manifest, not by layers alone.
4. **Access.** The caller still needs to read every member that the group
   consults. Someone who may not read the hosted member is refused, and does not
   get the public package instead.
5. **Order.** `namespace_owners` still decides first.
6. **Other formats.** NuGet and Cargo already give a whole name to the first
   member that has it. Generic groups have paths and no names. The rest already
   let a hosted member keep its names. They refuse the setting instead of
   accepting it without effect.

## Consequences

- A protected name no longer needs the public source, so it resolves while that
  source is down.
- A name that no hosted member has published yet is not protected. Reserve it
  with `namespace_owners`.
- A plugin prefix in a Maven group's index still comes from the first member that
  lists it.
- Go proxies are not open to clients yet, so Go is covered by store tests only.
- No schema change is needed.
