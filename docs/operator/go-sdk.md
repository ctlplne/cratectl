# Go client SDK

`ctlplne.dev/cratectl/pkg/cratectl` is a Go client for a cratectl registry,
licensed under MPL-2.0 like the other client libraries (see
[licensing](../licensing.md)). It uses only the Go standard library and
imports no cratectl core package.

```go
c, err := cratectl.New("https://cratectl.example.test", os.Getenv("CRATECTL_TOKEN"))
if err != nil {
	return err
}
// Upload a file to a generic repository, recording its build as properties
// in the same transaction.
stored, err := c.Upload(ctx, "builds", "app/1.0/app.tar", file, size, "", map[string]string{"build.number": "42"})
// Find it again, by property or by the name its format's metadata gives a package.
page, err := c.Search(ctx, cratectl.SearchQuery{Property: "build.number=42"})
// Release it, approve it as someone else, and promote it.
release, err := c.CreateRelease(ctx, "app", "1.0", []cratectl.ReleaseArtifact{{Repository: "builds", Path: "app/1.0/app.tar"}}, "release-app-1.0")
```

The client covers:

- repositories: read and create;
- artifacts: `/r/` uploads (with properties) and downloads;
- properties: read and replace;
- tenant search: text, package, version, format and property;
- releases: create, read, decide, promote, current state, rollback and
  evidence export.

A refusal comes back as `*cratectl.APIError`, with the HTTP status and the
registry's error code and action. `cratectl.IsNotFound` recognizes a 404.
Mutations that the registry makes idempotent take an `Idempotency-Key`.

The client never follows redirects. It sends its token only to the base
URL, and it bounds the responses it reads to 64 MiB. To trust a private
certificate authority or use a proxy, configure an `http.Client` and pass
it with `cratectl.WithHTTPClient`. The client still refuses redirects.

The SDK ships its MPL-2.0 text in `pkg/cratectl/LICENSE`. The architecture
check requires an MPL-2.0 identifier on every file under `pkg/`, a LICENSE in
each SDK directory, and no import of cratectl's core packages.
