# CI and workload identities

CI jobs can authenticate with the identity tokens their platform issues
instead of long-lived cratectl tokens. cratectl only verifies those tokens; it
never issues identity tokens or holds signing keys.

An administrator defines a trust policy with the issuer's public keys:

```sh
curl --header @/private/admin.header --request PUT --data @policy.json \
  https://cratectl.example.test/api/v1/workload-identities/acme-app
```

```json
{"issuer": "https://token.actions.githubusercontent.com", "audience": "cratectl",
 "public_keys": ["-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"],
 "claims": {"repository": "acme/app", "ref": "refs/heads/main"},
 "actor": "ci-app", "role": "writer", "max_ttl_seconds": 900, "enabled": true}
```

Keys configured explicitly let private and disconnected issuers work
without cratectl fetching anything; rotate them by replacing the policy. A
policy must pin at least one claim, and every listed claim must match
exactly.

A connected installation can instead discover the issuer's keys. Set
`"discover_keys": true` and give no `public_keys`. Without `networks`,
cratectl reaches the issuer at public addresses only, which suits a public
issuer such as GitHub Actions. A private issuer needs
`"networks": ["10.20.0.0/16"]`, which must be within the server's allowed
private networks:

```json
{"issuer": "https://token.actions.githubusercontent.com", "audience": "cratectl",
 "discover_keys": true,
 "claims": {"repository": "acme/app", "ref": "refs/heads/main"},
 "actor": "ci-app", "role": "writer", "max_ttl_seconds": 900, "enabled": true}
```

cratectl reads `ISSUER/.well-known/openid-configuration`, which must name
the same issuer and a `jwks_uri` under the issuer's origin and path. It
then reads that key set over TLS. Keys are reused for five minutes. A token
that fails to verify fetches them again, at most every 30 seconds per
issuer, so the issuer's key rotations take effect without an edit. If
discovery fails, the exchange is refused.

The job exchanges its token without other credentials:

```sh
curl --request POST --data "{\"token\": \"$ID_TOKEN\"}" \
  https://cratectl.example.test/oidc/exchange/acme/acme-app
```

The response holds a token for the policy's actor and role that expires
within `max_ttl_seconds`. The exchange is journaled with the policy, issuer,
subject and matched claims, but never the presented or issued token.
Publications made with the credential are attributable through the journal.
A build recorded with it carries a `workload` object naming the policy,
issuer, subject, matched claims and credential ID. That object travels with
the build into release evidence. cratectl keeps each credential's workload
identity until a day after the credential expires. Disabling or
editing a policy stops new exchanges at once; credentials already issued
remain valid until they expire or an administrator revokes them.
