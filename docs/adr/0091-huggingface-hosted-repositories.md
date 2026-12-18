# 0091: Serve hosted Hugging Face model and dataset repositories

Status: accepted. Hosted model and dataset repositories through the Hub API
subset that stock `huggingface_hub` 2.5.0 (`hf` and the Python library)
uses with the LFS transfer path, and model and dataset search. Local macOS
ARM64 evidence; Linux and CI replay pending. Branches and tags are served
(item 7). Xet storage, pull requests and spaces are not implemented;
proxies of the Hub are ADR 0110, groups ADR 0111 and replication ADR 0109.

## Problem

FMT.HUGGINGFACE requires repositories that `hf upload`, `hf download`,
`hf repos create`, `hf models ls`, `hf datasets ls` and the library's
`model_info`, `list_models`, `list_repo_tree`, `hf_hub_download` and
`snapshot_download` use unchanged.

A Hub repository is a git repository. Clients never speak git to it:
- they read revisions, trees and files through `/api/...` and
  `/[datasets/]NS/NAME/resolve/REVISION/PATH`;
- they write through a preupload call, the Git LFS batch API for large or
  binary files, and an NDJSON commit that names inline files, LFS files and
  deletions.

Model files are inert bytes to cratectl. It must never load, unpickle or
otherwise deserialize them.

## Decision

1. **Endpoint.** A hosted repository with `format: huggingface` serves the
   Hub API at `/huggingface/REPOSITORY`. Clients set `HF_ENDPOINT` to that
   URL. One cratectl repository holds many Hub repositories, each named
   `NAMESPACE/NAME`, models and datasets apart. Spaces are refused.
2. **Authentication.** The client sends `Authorization: Bearer TOKEN`.
   cratectl accepts the tenant token and mints nothing. `whoami-v2` reports
   the token's role. Anonymous requests get 401.
3. **Storage model.** Each Hub repository lives under
   `hf/{models|datasets}/NS/NAME/`:
   - `objects/SHA256` holds file contents, inline and LFS alike;
   - `commits/OID.json` holds an immutable commit document listing every
     file with its path, SHA-256, size, LFS flag and git blob ID. The
     document is canonical JSON, and its OID is the SHA-1 of those bytes.

   Commit documents are decoded strictly and re-encoded before use, so an
   OID always names exactly one tree. Trees hold at most 20,000 files with
   clean relative paths, no `.git` component, and no path that is both a
   file and a directory.
4. **Revisions.** A branch, `main` included, is its newest commit, by
   commit time, that is consumable together with all of its objects. A
   commit ID is that commit if it is consumable; a tag is the commit it
   names while both are consumable. Unknown names get `RevisionNotFound`.
   Denying or deleting a commit or any object it names moves its branch back
   to the previous complete commit; allowing or restoring moves it forward.
   In a repository that requires review, readers see only allowed commits
   and objects. Writers build on the newest commit that is neither denied
   nor deleted, reviewed or not, so uploads chain correctly before review.
5. **Writes.**
   - `POST api/repos/create` stores an empty initial commit. A second create
     gets 409 with the repository URL, which the client's `exist_ok` honours.
   - `POST api/validate-yaml` bounds the README it is sent and reports no
     findings. Model cards are files; cratectl does not interpret them.
   - Preupload sends files under 10 MiB without NUL bytes inline and the
     rest through LFS, and names each path's current blob or LFS ID so
     unchanged files are skipped.
   - The LFS batch API answers uploads only. Each action is a sealed grant
     valid for five minutes that names the tenant, actor, repository, object
     ID and size. Redeeming it re-authorizes the write. The upload is staged
     and synced against that ID and size: different bytes get 422 and are
     not stored.
   - The NDJSON commit takes `file`, `lfsFile`, `deletedFile` and
     `deletedFolder`. Inline files are staged and synced first. Every LFS
     file must already be stored with its declared size. The new tree,
     objects and commit document commit through the mutation journal in one
     transaction, under a per-repository advisory lock.
   - A `parentCommit` that is not the current head gets 412. Deleting a
     path the head lacks gets 404 `EntryNotFound`. `copyFile` and pull
     requests are refused. A commit names the branch it was made on; a
     commit to a branch that has none gets `RevisionNotFound`.
6. **Reads.** `resolve` gives `X-Repo-Commit`, `X-Linked-Etag` (the
   SHA-256 for LFS files, the blob ID otherwise) and `X-Linked-Size`, then
   serves the stored object through the shared read path. That path checks
   the object's decision and lifecycle and verifies its digest and size
   against the commit. Errors carry the Hub's `X-Error-Code` values
   `RepoNotFound`, `RevisionNotFound` and `EntryNotFound`, which the client
   turns into typed exceptions.
7. **Decisions.** Objects are content-addressed per Hub repository, so a
   decision on `hf/models/NS/NAME/objects/SHA256` applies to every revision
   that names those bytes.
8. **Search.** `GET api/models` and `api/datasets` list the repositories of
   that type whose `main` a reader can consume, under the same policy as
   revision reads. `search` matches a case-insensitive substring of
   `NAMESPACE/NAME` and `author` the namespace. Results are ordered by ID,
   or newest `main` first with `sort=lastModified`, and paged with the Hub's
   `Link: <...>; rel="next"` header and up to 1,000 entries a page. Each
   entry gives the ID, author, `main` commit and its time.

   `filter` (repeatable, all must match) and `pipeline_tag` select by the
   card of the `main` revision: the YAML front matter of its `README.md`,
   read without interpreting the rest, when the README is at most 256 KiB.
   A card's tags are its `tags` with its `library_name`, `pipeline_tag`,
   `license:` values, languages, `dataset:` and `base_model:` values and
   `task_categories:` values, as the Hub derives them. Filtered listings,
   and those asking for `full`, `cardData` or `expand` (of `author`,
   `cardData`, `lastModified`, `library_name`, `pipeline_tag`, `private`,
   `sha` and `tags`), also give each entry's tags, pipeline tag, library
   and, when asked, card data; repository info at any revision gives that
   revision's card the same way. Since the card is the served revision's
   README, a denied README withdraws its card with its revision. Other Hub
   filters, such as gating, downloads and inference providers, are refused
   with 400 rather than ignored. A listing that matches more than 1,000
   repositories fails with 422 rather than truncating.
9. **Xet.** `huggingface_hub` uses Xet storage whenever `hf_xet` is
   installed and the server offers it. cratectl does not offer it, so
   clients set `HF_HUB_DISABLE_XET=1` and use LFS.

## Consequences

- Revision resolution scans at most 1,024 commits of a branch, newest first.
  A branch whose newest 1,024 commits are all incomplete resolves to
  nothing rather than to an older commit.
- Limits: 96 MiB NDJSON commits with lines under 16 MiB and at most 10,000
  operations; inline files under 10 MiB; 8 MiB commit documents; 1,000
  objects per LFS batch; 256 files per preupload; the configured upload
  budget per LFS object.
- Repository deletion, history rewrites and squashes are not offered; the
  decision and lifecycle APIs withdraw commits and objects instead, keeping
  audit, holds and retention.
- Xet, pull requests and spaces remain.
  Deleting a branch or tag through the Hub API is refused; the decision and
  lifecycle APIs withdraw a branch's commits or a tag instead.

## Branches and tags

7. **Refs.** Branch and tag names are one path segment of letters, digits,
   `.`, `-` and `_`, never shaped like a commit ID, and a name is used by at
   most one branch or tag, ever.
   - `POST api/{models,datasets}/NS/NAME/branch/BRANCH`, with an optional
     `startingPoint` revision (default `main`), records an empty commit on
     the new branch whose parent is that revision's commit and whose tree is
     its tree. The branch's head is then derived like any branch's, with no
     mutable ref.
   - `POST .../tag/REVISION` with `{"tag": NAME, "message": ...}` stores an
     immutable tag document at `hf/.../tags/NAME.json` naming the commit the
     revision resolves to.
   - `GET .../refs` lists the branches and tags a reader can resolve, with
     the commit each serves, as `huggingface_hub`'s `list_repo_refs` reads
     it; conversions and pull requests are empty. At most 1,000 stored refs
     are read.
   - An existing name answers 409. Stock `hf upload --revision NEW` creates
     the branch first; `huggingface_hub`'s `upload_file` to a missing branch
     gets `RevisionNotFound`.
