# 0233. Serve private editor feeds through an authenticated gateway

## Owner decision on 2026-12-21

The owner accepted the recommended gallery access model and the three
package definitions recorded in the qualification ledger. The five
families keep their hosted, proxy, group, replication, search,
authorization and lifecycle requirements.

## Private gallery reads

For VS Code family and JetBrains clients that omit repository credentials,
use a trusted gateway that authenticates the caller and authorizes the
specific gallery before forwarding requests. The gateway selects an
ordinary cratectl reader credential scoped to that tenant and feed.
It replaces any client-supplied registry authorization. An unrecognized
caller or gallery gets no credential and no private content.

The registry still authenticates and authorizes each request. A forwarded
user name, source address or custom identity header grants no access.
Configure least-privilege identities with read grants on restricted
repositories. Keep publication and administration on their own
authenticated routes. Use HTTPS and point metadata and download links
back through the authorized route. Keep credentials out of URLs,
generated metadata, shared caches and evidence. The gateway must keep
its own caller records when several users share a registry identity.

A gateway deployment and its credential storage remain outside cratectl.
Cratectl continues to own its access controls, policies and artifact
verification as specified in GOAL.md section 4.1.

## Other package definitions

- Agent Plugins use a marketplace JSON document and plugin ZIP archives.
- NVIDIA NIM uses an NGC proxy for registry and model assets.
- ML repositories expose a FrogML-compatible API.

The previously implemented ClawHub-compatible Skills format is unchanged.
The decisions allow implementation to proceed. They supply no provider
credentials, vendor account, permission to publish, or stock-client
acceptance evidence.

## Qualification

Check direct access, gateway authentication, reader grants, tenant
isolation, policy denial, revocation and recovery against exact bytes.
Exercise the unmodified clients with their private gallery settings.
Keep the client, service and deployment boundaries visible in evidence.
No anonymous private gallery route is authorized.
