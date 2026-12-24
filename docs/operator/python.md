# Python repositories and package metadata

A hosted `pypi` repository accepts ordinary twine uploads at
`/pypi/REPOSITORY/`. Configure pip with `/pypi/REPOSITORY/simple/`. A writer token
publishes; a reader token resolves and downloads permitted packages. Keep tokens
in a private client configuration or netrc, scoped to the registry. Do not put
credentials in index URLs or command arguments.

For hosted or cached discovery, use
`pip search --index https://packages.example.com/pypi/REPOSITORY/search QUERY`
with the same reader credential and HTTPS trust. The endpoint accepts the
search request used by pip. It matches package names and archive-derived
summaries and returns the newest matching release with an allowed, non-yanked
file. Search reads the current repository policy and retained references.
Proxy and group results require a current cached catalog and a validated
local archive. Search preserves group filename precedence and uses a lower
source when a current upstream absence permits it. A package or index
request can fill the proxy cache.
Narrow broad queries if the index reaches the configured metadata or result
budget. [pip search documentation](https://pip.pypa.io/en/stable/cli/pip_search/)

uv and Poetry publish to the same upload URL: `uv publish --publish-url
https://packages.example.com/pypi/REPOSITORY/`, or `poetry publish -r NAME`
with `repositories.NAME.url` set to it. Both read the index from
`/pypi/REPOSITORY/simple/`: a `[[tool.uv.index]]` entry marked `default = true`,
or a `[[tool.poetry.source]]` with `priority = "primary"`, keeps them off the
public index. Give their credentials through `UV_INDEX_NAME_USERNAME` and
`UV_INDEX_NAME_PASSWORD`, or Poetry's `http-basic.NAME` setting, rather than in
the project file.

The JSON index dates each file with PEP 700's `upload-time` and lists the
project's `versions` (ADR 0206). A hosted file is dated by its upload to the
repository, a proxy's by the upstream's recorded upload time, and a group's by
the member that answers for it. uv's `--exclude-newer` and pip's
`--uploaded-prior-to` read these times; a proxy file its upstream left undated
stays undated, and such clients then treat it as their own policy says.

The registry checks the distribution filename and embedded Name/Version against
the upload. Metadata of headers alone, without a description, is complete, as
uv's and Poetry's build backends write it for a project without a readme. Requires-Python comes from those bytes. ZIP wheels and ZIP/tar.gz
source distributions are inspected without extraction or execution. Source
package code runs only if the consuming build client chooses to build it. A
successful structural/hash check is not a malware, vulnerability or license verdict.

Configure an upstream mode `proxy` with its simple-index URL, explicit network
CIDRs and optional tenant credential reference. If files use another base path
or authority, add a `download_sources` entry with its own CIDRs and credential
reference. Public PyPI normally uses `https://pypi.org/simple/` for metadata and
`https://files.pythonhosted.org/packages/` for files. Private destinations also
require the server's operator network ceiling. URL queries, embedded credentials
and cross-authority redirects remain rejected.

The default `python_index_format` is `auto`, preferring version 1 JSON with HTML
fallback. Use `html` or `json` to request that representation from an upstream.
Clients can request HTML or `application/vnd.pypi.simple.v1+json` from cratectl.
File links preserve wheel filenames and bind exact source URLs and hashes.
Metadata refresh never changes an already issued pinned URL's binding.

A mode `group` repository combines an ordered list of hosted/proxy members.
The first source owns each filename collision; denied or quarantined files cannot
fall through. Reserve an exact normalized project with a namespace owner such as
`"private-project/": "internal-python"`. While a proxy member's origin is down,
a project the proxy has not cached stops the lookup, even when a hosted member
has it. A namespace owner keeps your own projects installable, and so does a
group that is set to [protect the names you publish](proxy-and-group.md#stop-dependency-confusion). Readers need grants to all selected
members. Publish and change yanks on a hosted member.

To diagnose a failed locked install, check the current group grant,
credential and policy on each locked distribution. After access is
restored, use `uv sync --frozen` or `poetry install` in a fresh virtual
environment with an empty client cache. Keep the original lockfile.
If the upstream is unavailable, both the index and the requested file
must be available to the proxy. A stale copy is usable only within the
configured window and when the upstream permits it. A
`must-revalidate` response prevents offline reuse of that stale copy.

Metadata sidecars (`FILE.metadata`) contain the exact core metadata from the
validated parent archive. The parent's current authorization, digest policy and
stored-byte integrity govern both responses. A review-required proxy hides
unfetched files. A conventional `/pypi/REPOSITORY/files/FILENAME` read performs
durable quarantined intake; inspect inventory and manually review the exact
digest before it becomes a candidate.

Administrators can PUT `/api/v1/repositories/REPOSITORY/yanks` with an
Idempotency-Key and `{"filename":"FILE.whl","yanked":true,"reason":"reason"}`.
Set `yanked` false to restore ordinary resolution. A yank advises native selection;
an exact pip pin may still fetch it. Use a digest denial to block package and
sidecar reads. Cache inspection distinguishes origin, integrity, metadata and
transient failures; repair the origin then expire the affected cache path.

Defaults are a 64 MiB encoded upload/distribution budget (`--python-upload-bytes`),
256 MiB expanded archive budget (`--python-expanded-bytes`), 10000 entries
(`--python-file-budget`) and 1 MiB core metadata (`--python-metadata-bytes`).
The shared native index budgets cap file count and total metadata. Operators size
these safety controls for their infrastructure; no partial index is returned.

Legacy development references without archive validation fail closed. Re-upload
the same exact bytes through a writer to enrich them safely; an existing digest
decision remains attached to those bytes. This is not a production upgrade or
recovery qualification. Root indexes list authorized hosted/cached inventory.
Full upstream enumeration, hashless sources, all standards/clients, lifecycle
and the complete security/fault campaign remain open.

## Required provenance (PEP 740)

A proxy can require PEP 740 attestations from the publishers you trust,
verified offline against Sigstore's trusted root (ADR 0175). The index's
JSON form names each file's provenance URL; on pypi.org it is under
`https://pypi.org/integrity/`, so add that as a download source:

```json
{"settings": {"upstream": {"url": "https://pypi.org/simple/", "networks": ["0.0.0.0/0", "::/0"]},
  "download_sources": [{"url": "https://files.pythonhosted.org/", "networks": ["0.0.0.0/0", "::/0"]},
                       {"url": "https://pypi.org/integrity/", "networks": ["0.0.0.0/0", "::/0"]}],
  "pypi_provenance": {"trusted_root": "<the contents of trusted_root.json>",
    "identities": [{"issuer": "https://token.actions.githubusercontent.com",
                    "subject_prefix": "https://github.com/pypa/sampleproject/"}]}}}
```

When the proxy first fetches a file, it also fetches the file's provenance.
It verifies each attestation as the Sigstore bundle it represents: Rekor's
signed timestamp, the entry's binding, the Fulcio chain, and the publisher's
issuer and workflow. PEP 740 attestations carry no RFC 3161 timestamps, so
one whose only entry is in a Rekor v2 log does not verify (ADR 0182). A verified statement must name this file and its
SHA-256. Without such an attestation nothing is stored, and the request
fails with `upstream_provenance_failure`. The file is then withheld from the
index. A stored file records the workflow that verified it. A configuration
change lets refused files be verified again under the new policy. A file
published before attestations existed carries none and is refused.
