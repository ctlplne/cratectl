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

Keys are configured explicitly, so private and disconnected issuers work
without cratectl fetching anything; rotate them by replacing the policy. A
policy must pin at least one claim, and every listed claim must match
exactly.

The job exchanges its token without other credentials:

```sh
curl --request POST --data "{\"token\": \"$ID_TOKEN\"}" \
  https://cratectl.example.test/oidc/exchange/acme/acme-app
```

The response holds a token for the policy's actor and role that expires
within `max_ttl_seconds`. The exchange is journaled with the policy, issuer,
subject and matched claims, never the presented or issued token, so builds
and publications made with it are attributable to the workload. Disabling or
editing a policy stops new exchanges at once; credentials already issued
remain valid until they expire or an administrator revokes them.
