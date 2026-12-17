# Bower repositories

## Publish

Pack the package (with `bower.json` naming it) as a gzip tarball and
upload each version:

```bash
curl --fail --header @/private/path/writer.header --upload-file greet-1.0.0.tar.gz https://REGISTRY/bower/REPO/greet/1.0.0.tar.gz
```

Versions are immutable. cratectl turns each into a git commit tagged
`v1.0.0`, which bower reads.

## Consume

`.bowerrc`:

```json
{"registry": {"search": ["https://bower:READER_TOKEN@REGISTRY/bower/REPO"]}}
```

and, for git, a `.netrc` entry `machine REGISTRY login bower password
READER_TOKEN`. Then `bower install greet#~1.0.0`. A retired or denied
version disappears from the tags until it is restored or allowed.

Groups resolve each package from the first member holding it. Proxies
support upstream registries whose packages are git repositories served
over plain (dumb) HTTP, such as another cratectl. GitHub-hosted packages
cannot be proxied.
