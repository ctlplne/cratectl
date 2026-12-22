# NVIDIA NIM repositories

An `nvidia` repository holds the model files that an NVIDIA NIM container
downloads ([ADR 0235](../adr/0235-nvidia-nim-repositories.md)). Keep the
container image itself in an OCI repository. No NIM container has been tested
against cratectl yet. The journeys use curl and a controlled NGC.

## Proxy NGC

```json
{"name":"nim","format":"nvidia","mode":"proxy","access":"restricted","require_review":true,
 "settings":{"upstream":{"url":"https://api.ngc.nvidia.com/","networks":["PUBLIC_NETWORK"],"credential_ref":"ngc"},
 "download_sources":[{"url":"https://xfiles.ngc.nvidia.com/","networks":["PUBLIC_NETWORK"],"allow_signed_query":true}],
 "cache":{"fresh_seconds":3600,"negative_seconds":30,"stale_seconds":86400}}}
```

Bind `ngc` to an NGC personal key whose organization may use NIM. Your NVIDIA
agreement governs the models. Leave out `credential_ref` to read only NGC's
public models. If a download fails with `upstream_authority_failure`, NGC
signed a URL on a host that is not in `download_sources`.

## Configure a container

```sh
export NGC_API_KEY="$(cat /private/path/token)"
export NGC_API_ENDPOINT=registry.example/nvidia/nim
export NGC_AUTH_ENDPOINT=registry.example/nvidia/nim
export NGC_API_SCHEME=https
docker run --rm -e NGC_API_KEY -e NGC_API_ENDPOINT -e NGC_AUTH_ENDPOINT -e NGC_API_SCHEME \
  registry.example/nvcr/nim/meta/llama-3.1-8b-instruct:1.3
```

The key is a cratectl reader token. The endpoints have no scheme. Listed
links work for 24 hours without the token, and stop at once when the token,
its grant or the version is withdrawn. Treat them as secrets.

## Publish your own model

```sh
model=https://registry.example/nvidia/nim-local/v2/org/acme/team/ml/models/fraud/versions/1.0
curl --fail -H @/private/path/header -T config.json "$model/files/config.json"
curl --fail -H @/private/path/header -X PUT "$model" \
  -d '{"files":[{"path":"config.json","size":512,"sha256":"..."}]}'
```

Each upload answers the file's size and SHA-256. The last request publishes
the version, which never changes. One version holds up to 5,000 files.

| Code | Meaning | Do |
| --- | --- | --- |
| `nvidia_file_missing` | The list names bytes this model never received. | Upload them to the same model, then publish again. |
| 409 on publication | The version exists. | Publish a new version. |
| 403 on a listing or link | The version or one of its files is denied or awaits review. | Decide on each digest. |

## Govern

Search with `/api/v1/search?format=nvidia&package=nim/meta/llama&version=1.0`.
In hosted repositories, denying one file withholds its whole version. A proxy
lists every file and refuses the denied one, so the container's download
fails. NGC gives no SHA-256 for some older models, and the listing shows null
for those files. Use `require_review` to decide on the digests received.
Retention retires a version's manifest and keeps its files.
