# 0152: VCS repositories: governed git release tags

Status: accepted. Local macOS ARM64 evidence with stock git 2.54.0 and a
stock `git http-backend` upstream; no Linux replay yet.

## Problem

GOAL's baseline includes Artifactory's VCS repositories (FMT.VCS). Those
let builds fetch sources from git hosts through the artifact manager:
cached, governed and still available when the host is not. Stock git is
the client. A governed copy must keep git's own object names, so signed
tags and commit IDs still verify.

## Decision

1. **Unit of governance.** A VCS repository holds git repositories
   (`/vcs/REPO/NAME.git`, where NAME is up to four segments such as
   `owner/project`). The unit of governance is the release tag. Each tag is
   one reference artifact (`NAME.git/refs/tags/TAG`, holding the object it
   names). Lifecycle, policy, search and replication act on it.
2. **Objects.** Objects are stored as loose objects at
   `NAME.git/objects/xx/…`. They are content-addressed by git's SHA-1 name,
   which `internal/crypto` computes, and shared between tags. Integrity
   rests on each file's SHA-256, as for every artifact.
3. **Hosted publication.** A writer runs `git push` over smart HTTP
   (`git-receive-pack`).
   - **Capabilities:** report-status, atomic and ofs-delta.
   - **What is accepted:** only tag creations. Tags are immutable. Branch
     updates, deletions and moved tags are refused per ref, and an atomic
     push with any refusal records nothing.
   - **Checks:** each pack is checked: its checksum, every object's name
     against its content, every delta (bases outside a thin pack come from
     stored objects), and every object's structure. Tree entries named `.`,
     `..` or `.git` are refused. Every object a tag reaches must be in the
     pack or already stored. A tag must lead to a commit.
   - **Recording:** the tags and the new objects they reach are recorded in
     one transaction.
4. **Reads.** Clients read over git's dumb HTTP protocol.
   - `info/refs` lists each consumable tag (annotated tags with their
     peeled commit). It also lists `refs/heads/main` at the newest tag, so a
     plain clone checks out the latest release.
   - `HEAD`, an empty pack list and the loose objects complete the
     repository.
5. **Proxy.** A proxy mirrors upstream repositories reached over smart HTTP
   (GitHub, GitLab or any git server) at `UPSTREAM/NAME.git`.
   - **Refs.** Branches and tags are cached under the repository's cache
     policy.
   - **Fetching objects.** When a client asks for the object a current ref
     names, the proxy fetches that ref's objects as one complete pack. It
     names the refs it already holds as `have`s, so later fetches carry
     only new objects.
   - **Checks and storage.** The pack is checked as above, and its objects
     are stored with the requested one in a single retrieval completion.
     Objects that no current ref reaches are not fetched.
6. **Group.** A repository resolves from the first member holding it,
   under that member's grants.
7. **Replication.** Objects are re-checked against their names. A tag's
   reference must name the object its source metadata records. The feed's
   path order brings objects before the tags that need them.
8. **Execution.** Nothing in a repository is executed. There are no hooks,
   no filters and no checkout.

## Limits

- **Bounds:** a pack is at most 256 MiB, an object 64 MiB, a push 100,000
  objects and 1 GiB inflated. There are at most 10,000 refs and 1,000 ref
  updates per push.
- **Reads:** the dumb protocol fetches one object per request, which suits
  release snapshots rather than very large histories. Shallow clones
  (`--depth`) are not available.
- **SHA-1:** git's names are used without SHA-1 collision detection.
  Stored objects are never replaced, and integrity uses SHA-256.
- **Review:** in a repository that requires review, every object needs an
  allow decision before it can be read.

## Consequences

Stock git publishes and consumes governed release tags with their real
object names and signatures. Proxies keep upstream releases available
after the host changes or disappears.
