# 0220: SCIM PATCH messages without the schemas member

Status: accepted. Local macOS ARM64 evidence with Authentik 2026.11.1;
Linux replay pending.

## Problem

RFC 7644 section 3.5.2 requires a PATCH request to name the PatchOp
message schema, and cratectl refused one that did not (ADR 0123).
Authentik 2026.11.1, an identity provider product, sends its group
membership changes with the schema but its attribute changes without it:

```json
{"Operations": [{"op": "replace", "value": {"displayName": "Platform", "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "externalId": "..."}}]}
```

cratectl answered 400, so a group renamed in Authentik kept its old name in
cratectl. A role mapped to the old name kept granting that role to its
members, while Authentik retried the change without end.

## Decision

A PATCH body that names no schema is read as a PatchOp message. A body that
names schemas must still name the PatchOp schema, and every body must still
carry 1 to 1,000 operations that each validate as before. Inside a value
without a path, `schemas`, `id` and `meta` stay ignored.

## Consequences

- A group rename in Authentik reaches cratectl, and credentials above what
  the renamed group's mapping grants are revoked, as for any group change.
- A PATCH from a client that omits the member is no longer refused for that
  alone. The operations decide what it changes, so this widens nothing a
  provisioning credential may do.
