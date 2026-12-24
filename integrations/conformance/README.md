# Conformance suite

This suite checks a running cratectl installation with the package managers' own
clients. Operators can run it after an installation or upgrade, and authors of
adapters, gateways and mirrors can run it against their work. It uses only the
public API, needs no source checkout of cratectl and is licensed under MPL-2.0.

Suite version: 1.0.0. The first number changes when a check changes its meaning,
the second with a new check or format, the third with a repair. Compare reports
of one version only.

## Run it

You need Python 3.11 or later, the clients of the formats to check on `PATH`, and
the token of a tenant administrator in a private file. Use a tenant for tests:
the suite creates repositories and credentials in it.

```sh
python3 conformance.py --url https://packages.example.test \
  --admin-token-file /private/admin.token --ca-file /private/ca.crt \
  --report report.json
```

`--format npm` checks one format and may be repeated. `--list` prints the checks
and formats. The suite asks no other host, except that Maven fetches its own
plugins from Maven Central, or from the mirror that
`CRATECTL_MAVEN_CENTRAL_MIRROR` names.

| Format | Clients | Note |
| --- | --- | --- |
| cargo | cargo | HTTPS only |
| generic | curl | |
| go | go | HTTPS only; the suite uploads the module |
| maven | mvn, java, keytool | |
| npm | npm, node | |
| nuget | dotnet | with `--ca-file` not on macOS, where dotnet trusts the keychain only |
| oci | oras | |
| pypi | pip, twine | |

## What it checks

For each format the suite creates a restricted repository and a group that
anybody may open. A writer, a reader and a stranger then use the client:

1. The reader gets exactly what the writer published, and a second version beside
   it. A version cannot be replaced.
2. A reader cannot publish. A stranger and a made-up credential get nothing.
3. A group serves its member to a reader of the member, and to no one else.
4. A denied version is withheld, through the group as well, and returns once it is
   allowed.
5. A withdrawn grant and a revoked credential take effect at once.

It does not check replication, recovery, performance, proxies or the management
console, and a pass certifies nothing.

## Read the result

| Exit status | Verdict | Meaning |
| --- | --- | --- |
| 0 | `passed` | every check of every selected format passed or cannot apply |
| 1 | `failed` | a check failed, or the suite itself did |
| 2 | `incomplete` | nothing failed, but a format was not checked, as when its client is missing |

The report names the suite version, the clients' versions and each check with its
result: `passed`, `failed`, `error`, `not-run` if it builds on a check that did not
pass, and `not-applicable` with the reason. Credentials of the run are redacted.

A client that fails for a reason of its own looks refused. Each refusal therefore
follows a success of the same client with the same package, but read the client's
output in the report before you blame the server.

At the end the suite removes its repositories and revokes its credentials.
cratectl keeps the bytes of removed repositories until an administrator collects
them. `--keep` leaves everything in place.

## Add a format

Write a Python file and pass it with `--format-file`. It defines:

| Name | Meaning |
| --- | --- |
| `NAME`, `FORMAT` | the format's name in reports and in cratectl |
| `CLIENTS` | pairs of a name and the command that prints its version |
| `package(name)` | a package name that is valid in the format |
| `publish(session, repository, token, name, version, text)` | publish a package that holds the text |
| `fetch(session, repository, token, name, version)` | fetch it into an empty place and return the text |
| `governs(path, name, version)` | whether this stored path stands for the version in a decision |
| `requires(session)` | optional; raise `NotApplicable` if the set-up cannot serve the client |
| `MUTABLE` | optional; why a version of this format may be replaced |

`session.directory()` gives an empty private directory and `session.run()` runs a
client without the caller's environment. It raises `Refused` when the client
fails. Raise `Refused` yourself if you talk to the server directly.
`formats/generic.py` is the shortest example. The versions used are 1.0.0, 1.1.0
and 1.2.0.
