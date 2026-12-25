# 0265. A tenant follows a manifest

Status: accepted.

## Problem

Operators keep what they run as code, review a change before it is made, and want to
see when somebody has changed a system by hand. cratectl had this for one thing: the
creation of a hosted repository. Access, labels, policies, templates, release stages,
webhooks and sign-in had to be set request by request. Two administrators who changed
the same setting at once did not notice each other.

## Decision

1. One JSON manifest describes a tenant: its repositories of every mode with settings,
   labels, owners, grants, path selectors, quota, policies and purge schedule; templates,
   release stages, webhooks, queues, workload identities, and how groups and people sign
   in.
2. What a manifest does not name is left alone, and a plan lists it as `unlisted`. A
   list that it names, such as a repository's grants, is complete. A thing that it names
   with null should not exist, where the API can delete it. It never removes a
   repository.
3. `cratectl configuration-plan` compares the tenant with the manifest, and shows each
   change with what is there now. `configuration-apply` needs the digest of a plan. It
   compares again and makes exactly those changes, or none if the plan is another one now.
4. A change can name the journal entry up to which its caller has read:
   `Cratectl-Unchanged-Since`. The server makes it only if the journal has no later
   change of the same thing, in the transaction that makes it. The journal already
   records every change with what it is about, so this covers all of them without a
   revision number for each table. A repository's settings, quota and policies count as
   one thing, because one request can replace them all.
5. Each change carries a key. When an answer gets lost, the command asks again and the
   server makes the change once.
6. A field that is empty on one side may be missing on the other. For settings of a
   repository the server's own preview says how it would keep them.
7. `configuration-read` describes a tenant as a manifest that it matches, to begin from.
8. The Terraform provider has the same as one resource, `cratectl_tenant_configuration`.
   Its plan shows the changes, applying a saved plan makes these or none, and destroying
   it ends the management and removes nothing.

## Consequences

- The manifest has the form of the API, so a new setting of a part needs no change
  here. A new part does.
- An apply is many requests. When one is refused, the earlier ones stay, the command
  says how many, and the next plan shows the rest.
- Credentials are not in it. Settings name the credentials of sources, and tokens are
  issued with their own commands.
- `repository-plan` and its version 1 stay as they are.
