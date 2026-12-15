# Build information and dependency graphs

CI records each build after publishing its outputs:

```sh
curl --header @/private/ci.header --request PUT --data-binary @build-info.json \
  https://cratectl.example.test/api/v1/builds
```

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
builds the caller can see. Use it to find what a vulnerable library reaches.
