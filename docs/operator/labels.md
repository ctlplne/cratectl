# Repository labels and artifact properties

Labels organize repositories and properties annotate artifacts. Neither
grants access; every read still applies the repository's grants, decisions,
review and lifecycle.

Administrators replace a repository's labels:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"labels": {"team": "web", "tier": "prod"}}' \
  https://cratectl.example.test/api/v1/repositories/web/labels
```

List repositories by label with `GET /api/v1/repositories?label=team=web`.

Writers replace an artifact's properties, for example its build:

```sh
curl --header @/private/writer.header --request PUT \
  --data '{"path": "app/1.0/app.tar", "properties": {"build.number": "42"}}' \
  https://cratectl.example.test/api/v1/repositories/web/properties
```

Find artifacts by property across every repository you can read with
`GET /api/v1/search?property=build.number=42`, optionally with `q`. At most 64
labels per repository and 64 properties per artifact are kept; keys are
lowercase letters, digits, `.`, `-` and `_`.

Generic and Maven deploys can set properties the way Artifactory clients
do, with matrix parameters on the `/r/` URL or, for JFrog's own client, on the
`/artifactory/` URL ([builds](builds.md)). A parameter is `;key=value`
after any path segment, and values are URL-escaped:

```sh
curl --header @/private/writer.header --upload-file app.tar \
  'https://cratectl.example.test/r/web/app/1.0/app.tar;build.name=app;build.number=42'
```

The file is stored at `app/1.0/app.tar`, and its properties are replaced by
the parameters in the same transaction that publishes it. A Maven
repository URL can carry them for every file a build deploys, for example
`https://cratectl.example.test/r/libs;build.name=app;build.number=42/`.
Checksum and `maven-metadata.xml` uploads ignore them. A download with
matrix parameters is served only if the artifact has those properties, and
otherwise answers 404. An invalid key, a repeated key or more than 64
properties is refused with `400 invalid_properties`. Because `;` starts
parameters, generic paths cannot contain a literal `;`.

## Access

Everybody in a tenant can read a repository with `"access": "tenant"`, and everybody with
the role `writer` can write to it. A repository with `"access": "restricted"` is open to
administrators and to those who have a grant:

```sh
curl --header @/private/admin.header --request PUT --header 'Idempotency-Key: grant-0001' \
  --data '{"actor": "ci-release", "read": true, "write": true}' \
  https://cratectl.example.test/api/v1/repositories/web/grants
curl --header @/private/admin.header --request PUT --header 'Idempotency-Key: grant-0002' \
  --data '{"team": "Data Platform", "read": true, "write": false}' \
  https://cratectl.example.test/api/v1/repositories/web/grants
```

An actor is the name that a credential was issued for. A team is a group that your
identity provider keeps through [SCIM](scim.md), named by its display name in any case.
Its active members have the access for as long as they are in the group. Whoever leaves it
loses the access with the next request ([ADR 0263](../adr/0263-grants-for-teams.md)). Somebody with
several grants has the rights of all of them. Writing also needs a credential with the role
`writer`.

`GET .../grants` lists who has access. `"read": false, "write": false` takes a grant away.
The console shows both under Settings. Groups that a person brings to a sign-in through OIDC,
SAML or LDAP decide [roles](sso.md), not grants.

## Owners

An administrator delegates a repository to owners:

```sh
curl --header @/private/admin.header --request PUT --data '{"owners": ["team-lead"]}' \
  https://cratectl.example.test/api/v1/repositories/team/owners
```

Owners may change that repository's grants (`PUT .../grants`), review policy
(`PUT .../policy`) and labels. Ownership adds no content access: an owner's
role and grants still govern reads and writes. Quotas, owners and every other
setting stay with administrators. Clearing the owners revokes the delegation.

Teams can own a repository too. A team is a SCIM group, named by its display
name, matched without regard to case:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"owners": ["team-lead"], "teams": ["Platform"]}' \
  https://cratectl.example.test/api/v1/repositories/team/owners
```

Every active account in the Platform group then owns the repository. Changes
the identity provider makes through SCIM take effect at the next request:
an account removed from the group, or deactivated, no longer owns it. A
`PUT` without `teams` leaves the teams unchanged, and `"teams": []` clears
them. `GET .../owners` lists both, with team names in lowercase. A
repository has at most 32 owners and 32 owner teams.

## Archiving

An administrator archives a hosted repository to freeze it:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"action": "archive", "expected_revision": 0, "reason": "release line closed"}' \
  https://cratectl.example.test/api/v1/repositories/web/state
```

Clients keep reading an archived repository. Uploads, deletion, property
changes and every other content change answer `409 repository_archived`, and
open uploads are cancelled. Holds can still be placed. `resume` does not
unarchive; send `unarchive` with the current revision. Proxies and groups
cannot be archived. With an object store configured, an archived
repository's bytes can leave the local disks; see
[storage tiers](object-store.md#storage-tiers).

## Path selectors

Path selectors give an actor access to part of a restricted generic, Maven,
npm, PyPI, OCI, Go, Cargo, NuGet, Composer, Conan, Hugging Face or Terraform
repository without a repository grant:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"actor": "acme-ci", "selectors": [{"selector": "com/acme/app/", "write": true}, {"selector": "com/acme/", "write": false}]}' \
  https://cratectl.example.test/api/v1/repositories/vault/selectors
```

A selector ending in `/` matches every path below that directory; any other
selector matches one exact path. Selected access only applies to
path-addressed `/r/` requests and to requests of the other clients above that
name one package.
Listings, artifact pages and other protocols keep the repository hidden from
a selected actor. `/api/v1/search` finds the paths that its path selectors
name, but not those of expression selectors
([ADR 0237](../adr/0237-search-within-selectors.md)). Writing also needs a writer credential.
Repository owners may manage selectors, and an empty list revokes them. Read them at the
same address: everybody's in pages, or one actor's with `?actor=acme-ci`.

An actor's access is its repository grant together with its selectors.
Revoking the grant leaves the selectors in force, and an actor with a read
grant still writes below a writable selector, but nowhere else. In the
console, a restricted repository's settings show and replace one actor's
selectors.

In a Go repository, `example.test/acme/` selects every module below that path.
Write capital letters as the protocol does, `!words` for `Words`. In a Cargo or
NuGet repository, `acme-words/` or `acme.words/` selects one package, with its
name in lower case ([ADR 0251](../adr/0251-go-cargo-and-nuget-selectors.md)).

These selectors cover one package of the remaining clients
([ADR 0253](../adr/0253-composer-conan-hub-and-terraform-selectors.md)). Those
stored before this release now take effect.

| Repository | Selector |
| --- | --- |
| Composer | `acme/words/` |
| Conan | `words/`, or `words/1.0.0/` for one version |
| Hugging Face | `models/acme/words/` or `datasets/acme/words/` |
| Terraform module | `modules/acme/words/aws/` |
| Terraform provider | `providers/words/`, without the repository's name |

Conan resolves a version range with a search, which stays closed. Require an
exact version instead.

In an npm repository, `@acme/` selects a scope and `@acme/words/` one package
with its versions, tarballs and dist-tags
([ADR 0236](../adr/0236-npm-package-selectors.md)). Keep the final `/`. npm
selectors stored before this release granted nothing and now take effect.

In a PyPI repository, `acme-words/` selects the project of that normalized name
([ADR 0243](../adr/0243-pypi-project-selectors.md)). PyPI selectors stored before
this release now take effect.

In an OCI repository, `acme/web/` selects the image of that name, and any
image named below it, with its tags, manifests, layers and referrers
([ADR 0242](../adr/0242-oci-image-selectors.md)). Keep the final `/`: a pull
reads a manifest and then its layers, so a selector for one tag is not enough.
OCI selectors stored before this release now take effect too. The registry's
catalog and tenant search do not show selected images.

For a restricted generic group, grant access to the path on the group
and on the members it must consult. An inaccessible first member stops
the lookup. A later member with the same path cannot supply its copy.
Revoking the group selector leaves a separate member grant in force.
After a group reconfiguration, retry a 503 from an in-flight download
against the current group. The retry may select a different owner.

### Expression selectors

A selector beginning `csel:` is a content selector expression, in the
subset of Sonatype's language that cratectl supports (ADR 0176):

```json
{"actor": "acme-ci", "selectors": [
  {"selector": "csel:format == \"maven\" and coordinate.groupId == \"com.acme\"", "write": false},
  {"selector": "csel:path =~ \"/com/acme/app/[^/]+/app-[^/]+\\\\.jar\"", "write": true}]}
```

An expression compares these attributes with a quoted string:

- `format`: the repository's format, `maven` or `generic`;
- `path`: the path with a leading `/`;
- for Maven, `coordinate.groupId`, `coordinate.artifactId` and
  `coordinate.version`, read from paths in a version directory (timestamped
  snapshots included) and from `maven-metadata.xml`.

The operators are `==`, `!=`, `=^` (starts with) and `=~` (an RE2 regular
expression that must match the whole value). Comparisons combine with `and`
or `&&`, `or` or `||`, and parentheses. A comparison of an attribute the
path lacks is false, even with `!=`, so an expression never grants by
omission. Expressions are limited to 1,024 bytes, 32 comparisons, parentheses
nested 8 deep and 256-byte patterns, and an invalid one is refused.

## Templates

Administrators keep repository definitions as templates and create
repositories from them:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"definition": {"format": "pypi", "mode": "hosted", "access": "tenant", "settings": {}}, "labels": {"team": "python"}}' \
  https://cratectl.example.test/api/v1/templates/python-team
curl --header @/private/admin.header --request POST \
  --data '{"name": "py-alpha", "template": "python-team"}' \
  https://cratectl.example.test/api/v1/repositories
```

A repository created from a template goes through the same validation and
upstream credential checks as any other, and it gets the template's labels.
Changing or deleting a template never changes repositories already created
from it.

A template can also give each repository its access, which matters most
for `"access": "restricted"` definitions:

```json
{"definition": {"format": "pypi", "mode": "hosted", "access": "restricted", "settings": {}},
 "labels": {"team": "python"},
 "access": {"grants": [{"actor": "ci-readers", "read": true},
                       {"actor": "release-bot", "read": true, "write": true}],
            "owners": ["python-leads"]}}
```

Each repository then starts with those grants and owners, set in the same
transaction that creates it. The creation response, and its journal entry,
include them as `template_access`. Every grant needs `read`; `write` also
needs `read`. A grant can name a `team` instead of an `actor`. A template holds up
to 64 grants, each to a distinct actor or team, and up to 32 distinct owners. Owners manage the repository's grants, review
policy and labels without content access, as for owners set directly. An
invalid template is refused with `400 invalid_template`.
