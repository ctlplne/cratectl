# Build information and dependency graphs

CI records each build after publishing its outputs:

```sh
curl --header @/private/ci.header --request PUT --data-binary @build-info.json \
  https://cratectl.example.test/api/v1/builds
```

JFrog's client does all of this itself, in any CI system
([ADR 0260](../adr/0260-builds-from-jfrogs-client.md)). A job needs one profile with
the token of its writer, and names the build in every command:

```sh
jf config add cratectl --url=https://cratectl.example.test --interactive=false --access-token-stdin < /private/ci.token
jf rt ping
jf rt download libs/parser/1.4/parser.zip deps/ --flat=true --fail-no-op --build-name=app --build-number="$CI_RUN"
jf rt upload dist/app.zip libs/app/2.0/ --build-name=app --build-number="$CI_RUN"
jf rt build-add-git app "$CI_RUN"
jf rt build-publish app "$CI_RUN"
```

It uses generic and Maven repositories. A download names one exact file. Wildcards
work for uploads, which read them on the machine of the job. Searching with patterns,
deleting, copying and changing properties are not offered to this client. For packages
of other formats, publish with their own tools and send a document.

The client names a file that it downloaded by its name and SHA-1. If a build is
refused with `dependency_unknown`, the job's writer cannot read such a file, or two
different files fit. With `dependencies_alike`, more than 256 stored files have that
name: give them names of their own, for example with the version in the name.

The document uses the common build-info JSON shape: `name`, `number`,
`started`, `vcs` (revision, url, branch), `agent`, `properties` and `modules`
with `artifacts` (name, sha256, optional repository and path) and
`dependencies` (id, sha256). Fields cratectl does not keep are ignored.

- Every output must already be stored where the recording credential can read
  it, so a build never names bytes that were not published.
- Properties whose names suggest credentials (token, secret, password, key,
  auth, cookie, session and similar) are dropped and counted, and user
  information is removed from source URLs. Do not put credentials in other
  property names.
- A build number is recorded once.

`GET /api/v1/builds?name=app&number=7` returns a build to callers who can read
all of its outputs. `GET /api/v1/graph?digest=<sha256>&depth=3` answers where a
digest is stored, which builds produced it and which builds consumed it,
directly or through their outputs, up to depth 8 and 500 builds, among the
builds the caller can see. `truncated` says that a bound cut the answer. Use it
to find what a vulnerable library reaches.
