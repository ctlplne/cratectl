# 0226: Migrate Pulp Ansible repositories

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(pulpcore 3.126.0, pulp_ansible 0.31.0) and stock ansible-galaxy; Linux
replay pending.

## Problem

`cratectl migrate-pulp` refused Ansible repositories, one of the content
types MIGRATE.PULP names. A Pulp Ansible repository holds collection
versions and roles, which cratectl hosts, and may also hold collection
signatures, marks and deprecations.

## Decision

1. **Inventory.** A Pulp `ansible` repository maps to a cratectl `ansible`
   repository. Its latest version's collection versions are placed at
   `collections/NAMESPACE-NAME-VERSION.tar.gz` and its roles at
   `roles/NAMESPACE/NAME/VERSION.tar.gz`, where cratectl stores them. They
   download from `NAMESPACE-NAME-VERSION.tar.gz` and
   `NAMESPACE/NAME/VERSION.tar.gz` under the distribution, each with its
   Pulp artifact's SHA-256 and size. Names and versions must be usable
   path segments; a collection's namespace and name follow Galaxy's rule.
2. **Metadata that does not migrate.** Collection signatures, marks and
   deprecations are not migrated. A repository version holding any is
   refused, naming how many it holds, rather than migrated without them.
3. **Publication.** A collection goes through the Galaxy upload API with
   its SHA-256, as `ansible-galaxy collection publish` sends it. A role is
   put at its role path. Neither answers with the stored digest; verify
   compares it.

## Consequences

- Stock ansible-galaxy installs migrated collections with their
  dependencies, and migrated roles, from cratectl.
- A Pulp Ansible repository with signatures, marks or deprecations needs
  them removed, or another path, before it migrates.
- Pulp's Hugging Face caches are replaced by proxies (ADR 0227).
