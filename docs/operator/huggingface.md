# Hugging Face model and dataset repositories

A hosted repository with `format: huggingface` serves model and dataset
repositories to the stock `huggingface_hub` client (`hf` and the Python
library) at `/huggingface/REPOSITORY`.

```json
{"name": "models", "format": "huggingface", "mode": "hosted", "require_review": false}
```

## Configure the client

```bash
export HF_ENDPOINT=https://cratectl.example.test/huggingface/models
export HF_TOKEN=TOKEN
export HF_HUB_DISABLE_XET=1
```

cratectl does not offer Xet storage. `HF_HUB_DISABLE_XET=1` makes the client
use Git LFS uploads instead. Keep `HF_TOKEN` out of shell history and shared
files.

## Create and upload

Use a writer token. One cratectl repository holds many `NAMESPACE/NAME`
repositories:

```bash
hf repos create demo/tiny --repo-type model
hf upload demo/tiny ./tiny .
hf upload demo/tiny ./tiny . --delete README.md
hf repos create demo/corpus --repo-type dataset
hf upload demo/corpus ./corpus . --repo-type dataset
```

Each upload is one commit on `main`, or on the branch `--revision` names.
Files of 10 MiB or more, or with NUL bytes, go through LFS; smaller text
files are sent inline.

## Branches and tags

```bash
hf repos branch create demo/tiny dev
hf upload demo/tiny ./tiny-dev . --revision dev
hf repos tag create demo/tiny v1 --message "first release"
hf repos tag list demo/tiny
hf download demo/tiny --revision v1 --local-dir ./tiny-v1
```

A branch starts at `main`, or at the revision `--revision` names when it is
created, and `hf upload --revision NEW` creates a missing branch. A tag names
the commit its revision resolves to and never moves. Branch and tag names
are letters, digits, `.`, `-` and `_`; a name used by one branch or tag is
never reused. Deleting branches and tags through the Hub API is refused;
deny or delete their commits or tag documents instead.

## Download

Use a reader token:

```bash
hf download demo/tiny --local-dir ./tiny
hf download demo/tiny --revision COMMIT_ID --local-dir ./tiny-old
hf download demo/tiny config.json
```

`hf_hub_download`, `snapshot_download`, `model_info`, `list_repo_files` and
`list_repo_tree` work against the same endpoint.

## Search

```bash
hf models ls --search tiny
hf models ls --author demo --sort last_modified
hf datasets ls --search corpus
```

Listings show only repositories whose `main` you can download, matching a
case-insensitive substring of `NAMESPACE/NAME` and the author's namespace.

```bash
hf models ls --filter transformers --filter license:mit
hf models ls --pipeline-tag text-classification
hf datasets ls --filter task_categories:text-classification
```

`--filter` and `--pipeline-tag` match the card of `main`: the YAML front
matter of its `README.md` (up to 256 KiB). A card's tags are its `tags`, its
`library_name` and `pipeline_tag`, `license:LICENSE`, its languages,
`dataset:NAME`, `base_model:NAME` and `task_categories:TASK`. Several
filters must all match. Grants decide who may read, and no repository asks
its readers to request access first: `--no-gated` lists every match and
`--gated` lists none. `--sort downloads` orders by the
[recorded downloads](downloads.md) of each repository's most downloaded file in
the last 30 days. Other Hub filters, such as `--sort likes`, are refused. Narrow listings that match more than 1,000
repositories with `--search` or `--author`.

## Behaviour

- cratectl never loads repository files. Weights, pickles and notebooks are
  stored and served as bytes.
- Revisions are branches, tags or commit IDs. Every commit is immutable and
  is stored at `hf/models/NS/NAME/commits/OID.json`, and a tag at
  `hf/models/NS/NAME/tags/NAME.json`. File contents are stored at
  `hf/models/NS/NAME/objects/SHA256`, or under `hf/datasets/` for a
  dataset.
- Approve, deny, delete and restore commits and objects with the decision and
  lifecycle APIs at those paths. A branch is its newest commit whose
  document and objects are all consumable, so withdrawing a commit or a file
  it names moves the branch back; restoring it moves the branch forward. A
  withdrawn commit ID or tag gets `RevisionNotFound`.
- A decision on an object applies to every revision that contains those
  bytes.
- In a repository that requires review, nothing is downloadable until the
  commit and its objects are allowed. Writers can keep committing meanwhile.
- A commit whose parent is no longer `main` gets 412. Tampered LFS uploads
  are refused (422) and never stored.
- Limits: 96 MiB commit requests, 10,000 operations per commit, 20,000 files
  per revision, inline files under 10 MiB, 1,000 objects per LFS batch, and
  the configured upload budget per LFS object.
- Xet, pull requests and spaces are not implemented.

## Proxies

A `proxy` repository serves another Hub read-only (ADR 0110). Point its
upstream at the Hub's endpoint and bind a reader credential to that URL:

```json
{"name": "hub-proxy", "format": "huggingface", "mode": "proxy",
 "settings": {"upstream": {"url": "https://hub.example.test/huggingface/hub/", "credential_ref": "hub-reader"},
              "cache": {"fresh_seconds": 300, "stale_seconds": 86400, "negative_seconds": 60, "allow_no_store": true}}}
```

Clients use `HF_ENDPOINT=https://cratectl.example.test/huggingface/hub-proxy`
and download as from a hosted repository. The proxy resolves `main` or a
commit to the upstream commit and records its tree; each file is fetched once
and verified against its LFS SHA-256 or git blob ID. A newer upstream commit
appears after the catalog's fresh window. Downloads by commit ID keep working
for commits the upstream still serves. Uploads, repository creation and
listings are refused. `allow_no_store` is needed when the upstream marks its
responses `no-store`, as cratectl's hosted Hub API does.

The public Hub answers a file download with a redirect: small files to its
own resolve cache with a query, large ones to signed storage on its CDN or
Xet bridge. The proxy follows a redirect only to a configured download
source, so list those hosts with `allow_signed_query`:

```json
{"name": "hub-public", "format": "huggingface", "mode": "proxy",
 "settings": {"upstream": {"url": "https://huggingface.co/", "networks": ["0.0.0.0/0", "::/0"]},
              "download_sources": [
                {"url": "https://huggingface.co/api/resolve-cache/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true},
                {"url": "https://us.aws.cdn.hf.co/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true},
                {"url": "https://eu.aws.cdn.hf.co/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true},
                {"url": "https://cas-bridge.xethub.hf.co/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true},
                {"url": "https://cdn-lfs.hf.co/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}],
              "cache": {"fresh_seconds": 3600, "stale_seconds": 86400, "negative_seconds": 60, "allow_no_store": true}}}
```

Clients download with `HF_HUB_DISABLE_XET=1`; the proxy does not speak the
Xet protocol itself, and fetches Xet-backed files through the bridge's
ordinary downloads.

## Groups

A `group` repository serves several Hugging Face repositories under one
`HF_ENDPOINT` (ADR 0111):

```json
{"name": "hub-group", "format": "huggingface", "mode": "group",
 "settings": {"members": ["team-a", "team-b"]}}
```

Each model or dataset comes whole from the member that owns it: its explicit
namespace owner, or else the first member holding any commit of it. A denied
or deleted commit in the owner moves its `main` back; the group never falls
through to another member's copy. Readers need grants on every restricted
member. The group is read-only; publish to a member.

Pin a repository to one member with a namespace owner keyed by its path,
such as `{"hf/models/demo/tiny/": "team-b"}`. Members may also be Hugging
Face proxies. A proxy member serves only repositories that no hosted member
holds, whatever the order, so a public Hub cannot shadow a private model; a
repository pinned to a hosted member never comes from a proxy. With
`require_review`, the group serves only allowed commits and files, from
hosted and proxy members alike.

## Releases

A release can name a revision of a hosted repository and promote it to a
stage's Hugging Face repository (ADR 0178):

```json
{"name": "tiny", "version": "1.0.0",
 "artifacts": [{"repository": "models", "path": "hf/models/demo/tiny/revision/main"}]}
```

The revision resolves to its commit when the release is created, and the
release records the commit and every file it names. Promotion records the
same commit and files at the stage. There the commit's branch, usually
`main`, moves to it if it is new to the stage, and
`hf download demo/tiny --revision COMMIT` downloads it. Earlier commits
stay at the source, and a rollback does not move the branch. See
[Releases](releases.md).
