# Read registry evidence over local MCP

The standalone `cratectl-mcp` process offers scoped registry metadata to a
locally controlled MCP client. Build it with `make build-mcp`. The adapter
uses the existing management API and the current tenant, repository grants
and artifact policy that apply to other readers.

Use the appropriate scoped client credential and an absolute path to its
private configuration. Explicitly choose the registry authority and tenant.
The `--allow-metadata` flag authorizes those results to reach the local
client connected to this process. Obtain separate explicit consent before
forwarding any results beyond the deployment.

```sh
cratectl-mcp --client-config "$CLIENT" --authority https://localhost:38443 \
  --tenant first-team --allow-metadata
```

Configure the MCP client to start this command with stdio transport. The
current SDK supports MCP 2026-07-28 and negotiation with earlier supported
versions. The adapter checks the authority and current tenant credential on
every request. It accepts up to 64 distinct format names in a session.
An invalid format list returns `registry_response` before any repository
or artifact request. For `registry_scope`, check the configured authority,
tenant and role.

| Tool | What it answers |
| --- | --- |
| `cratectl_session` | who the credential is, and the formats of the registry |
| `cratectl_list_repositories`, `cratectl_get_repository` | repositories that it can read |
| `cratectl_list_artifacts`, `cratectl_get_artifact` | files with their exact digest and decision |
| `cratectl_get_artifact_lifecycle` | whether a file is held, deleted or purged |
| `cratectl_search` | files by a part of their repository, path or digest |
| `cratectl_get_scan` | the latest scan of a file: findings, decision and reasons |
| `cratectl_find_impact` | which files report a vulnerability, which builds used them and which releases carry them |
| `cratectl_get_release`, `cratectl_get_build` | what a release or a build consists of, by digest, and who approved it |
| `cratectl_plan_configuration` | how the tenant differs from [a manifest](configuration.md) |

List tools accept a bounded page size, literal search and the original opaque cursor
from the same read scope. The outputs identify the registered authority, tenant and
management endpoint. Free text of advisories and the properties of builds are left
out, because others have written them.

For a lifecycle check, pass the repository, exact path and 64-character
lowercase SHA-256 from the reference to `cratectl_get_artifact_lifecycle`.
The registry requires write access to that repository even though the
tool only reads. A mismatched digest returns an error. The response
identifies the reference, revision and whether the artifact is held,
deleted or purged. It omits the actor, reasons and case details. A deleted
reference can still have retained bytes. A purged reference cannot be
restored. Use the normal artifact read to check download policy.

## Let a client apply an approved plan

With `--allow-changes` there is one more tool, `cratectl_apply_configuration`. It takes a
manifest and the `approval_sha256` of its plan, and makes exactly the changes of that plan,
or none if the tenant has changed since. The client does not see the digest. Review the
plan yourself, and pass the digest on once you agree:

```sh
cratectl configuration-plan --config /private/admin.json --manifest my-team.json
```

Whatever the credential may not do, the tool cannot do either.

Credentials of sources, artifact bytes and other management addresses are outside this
tool set. Publish, approve releases and change the lifecycle of files with cratectl's
documented management tools.
The adapter uses local standard input and output, verified HTTPS to its
configured registry and a bounded read budget. It starts independently of
any model integration.
