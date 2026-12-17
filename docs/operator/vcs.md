# VCS repositories (git)

A VCS repository serves git repositories at `/vcs/REPO/NAME.git`. NAME may
have up to four segments, such as `team/tool`. git reads the token from
`.netrc` as the password: `machine REGISTRY login git password TOKEN`.

## Publish release tags (hosted)

```bash
git push https://REGISTRY/vcs/REPO/team/tool.git v1.0.0
```

Only tags are accepted, and they are immutable. Branch pushes, tag
deletions and moved tags are refused per ref, and an atomic push
(`--atomic`) with any refusal records nothing. A pushed tag must lead to a
commit, and every object it reaches must be pushed or already stored. To
withdraw a release, retire its tag with the lifecycle API at the path
`team/tool.git/refs/tags/v1.0.0`; restoring the tag brings it back.

## Clone

```bash
git clone --branch v1.0.0 https://REGISTRY/vcs/REPO/team/tool.git
```

`refs/heads/main` points at the newest consumable tag, so a plain clone
checks out the latest release. Reads use git's dumb HTTP protocol, one
request per object, and shallow clones are not available.

## Proxy an upstream git host

Create a proxy repository with `upstream.url` set to the host's base, for
example `https://github.com/`. Then `/vcs/REPO/owner/project.git` mirrors
`https://github.com/owner/project.git`. For a private upstream, bind a
credential such as `x-access-token:TOKEN` with basic authentication.

- Branches and tags follow the cache policy.
- The objects of the ref a client asks for are fetched once as a complete
  pack, checked and kept.
- Only smart-HTTP upstreams are supported.

Groups resolve each repository from the first member holding it.
