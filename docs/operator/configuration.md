# Keep a tenant's configuration as code

A manifest describes how a tenant should be. Keep it in Git, review changes to it, and let
cratectl show and make them.

## Begin with what you have

```sh
cratectl configuration-read --config /private/admin.json --tenant my-team > my-team.json
```

The file describes the tenant as it is. It holds no credentials. Repositories that are
archived, suspended or removed are named on standard error and left out.

## Plan and apply

```sh
cratectl configuration-plan --config /private/admin.json --manifest my-team.json
cratectl configuration-apply --config /private/admin.json --manifest my-team.json --approve DIGEST
```

A plan changes nothing. It shows each change with its place in the manifest, what is there
`before` and what will be there `after`. Give its `approval_sha256` to `configuration-apply`.
If the tenant or the manifest has changed since, the digest is another one, and nothing is
applied until you have looked again.

If somebody changes something while the command runs, that change stays. The command stops
and says how many changes it has made. Plan again to see the rest.

`configuration-plan --fail-on-changes` fails when the tenant differs from the manifest. Run it
on a schedule to notice changes by hand.

## The manifest

```json
{
  "version": 2,
  "tenant": "my-team",
  "repositories": {
    "apps": {
      "format": "npm", "access": "restricted", "require_review": true,
      "labels": {"stage": "build"},
      "owners": {"actors": ["lead"], "teams": ["Web Leads"]},
      "grants": [{"team": "Web", "read": true, "write": true}, {"actor": "auditor", "read": true}],
      "selectors": {"guest": [{"selector": "public-package/"}]},
      "quota": {"max_bytes": 107374182400},
      "retention_policies": {"old": {"min_age_seconds": 2592000, "keep_last": 10, "enabled": true}}
    },
    "npmjs": {
      "format": "npm", "mode": "proxy",
      "settings": {"upstream": {"url": "https://registry.npmjs.org/", "networks": ["104.16.0.0/12"]}, "cache": {"fresh_seconds": 300}}
    },
    "npm": {"format": "npm", "mode": "group", "settings": {"members": ["apps", "npmjs"]}}
  },
  "release_stages": {"production": {"position": 1, "required_approvals": 2, "targets": {"apps": "live"}}},
  "templates": {"old-one": null}
}
```

- What the manifest does not name stays as it is. A plan lists it as `unlisted`.
- A list is complete. An actor that is not among a repository's `grants` loses access.
- `null` deletes a template or a webhook. Other things can be disabled, not deleted, and a
  repository is removed only through its [lifecycle](native-lifecycle.md).
- A repository's format, mode and access cannot change. A plan reports that as a conflict
  and has no digest.

| Part of a repository | Fields |
| --- | --- |
| `format`, `mode`, `access`, `require_review` | `mode` is `hosted` and `access` is `tenant` unless you say otherwise |
| `settings` | those of a [proxy, a group](proxy-and-group.md) or a hosted Maven repository |
| `labels`, `owners`, `grants`, `selectors` | see [access](labels.md) |
| `quota` | `max_bytes`, `max_artifacts` |
| `signature_policy`, `vulnerability_policy` | the policy, or null for none. See [signatures](signatures.md) and [assessment](assessment.md) |
| `retention_policies` | by name: `min_age_seconds`, `keep_last`, `protect_tagged`, `min_idle_seconds`, `enabled` |
| `purge_schedule` | `interval_seconds`, `retired_seconds`, `max_targets`, `enabled`, and `authorize_future_purges` to consent to it |

A tenant also has `templates`, `release_stages`, `notification_endpoints`, `queues` and
`workload_identities`, each by name, and `scim_roles`, `oidc`, `saml` and `directory`. Their
fields are those that the [management API](management-api.md) takes. A field that does not
exist is refused, and so is a name that comes twice.

## With Terraform or OpenTofu

```hcl
resource "cratectl_tenant_configuration" "my_team" {
  authority = "https://localhost:38443"
  tenant    = "my-team"
  manifest  = file("${path.module}/my-team.json")
}
```

The plan shows the same changes in `changes`. Applying a saved plan makes these or none.
Destroying the resource ends the management and removes nothing. See
[the provider](terraform.md).

The [decision](../adr/0265-a-manifest-for-a-tenant.md) says why it works this way.
