# Machine learning repositories

An `ml-repository` repository stores models and datasets for JFrog's FrogML
SDK 3 ([ADR 0234](../adr/0234-machine-learning-repositories.md)). The server
keeps files and their digests. It never loads a model.

## Set up

```json
{"name":"models","format":"ml-repository","mode":"hosted","access":"restricted","require_review":false}
```

Grant publishers read and write, and consumers read. The repository name
`api` is reserved. FrogML needs Python 3.9 to 3.13. It takes the
installation's address without a path and a cratectl token:

```sh
export JF_URL='https://registry.example'
export JF_ACCESS_TOKEN="$(cat /private/path/token)"
```

For a private CA set `REQUESTS_CA_BUNDLE` to its PEM file.

## Publish and load

```python
import frogml

frogml.files.log_model(source_path="net.onnx", repository="models", model_name="fraud",
                       version="1.0.0", properties={"stage": "test"}, register_in_jml=False)
frogml.files.load_model(repository="models", model_name="fraud", version="1.0.0", target_path="fraud")
```

`log_model` takes `code_dir`, `dependencies` and `predict_file` together or
not at all. To publish a whole folder, a dataset or a namespaced name, use
`FrogMLStorage` from `frogml.storage.frog_ml`.

A version appears when its manifest is committed, with every file at once. It
never changes: publishing it again returns 409. Names and versions allow
letters, digits, dots, hyphens and underscores, up to 60 characters. One
version holds up to 5,000 files.

| Code | Meaning | Do |
| --- | --- | --- |
| `ml_version_exists` | The version is published. | Publish a new version. |
| `ml_file_missing` | The manifest names a file this model never received. | Upload it to the same model, then commit again. |
| `ml_upload_expired` | The upload started over 24 hours ago. | Start again. |
| 403 on a version | The manifest or one of its files is denied or awaits review. | Decide on each digest. |

## Govern

Search with `/api/v1/search?format=ml-repository&package=fraud&version=1.0.0`.
With review required, allow the manifest and each file. Denying any one file
withholds the whole version. Retention keeps the newest versions of each model
or dataset by retiring manifests; files stay, because versions can share them.
A release names a version's `model-manifest.json` and brings its files.

A group of hosted members serves a model from the first member that ever
published it, including what policy hides there. A replica copies versions and
follows denials at its source.

## Proxy another repository

```json
{"name":"models-mirror","format":"ml-repository","mode":"proxy","access":"restricted","require_review":true,
 "settings":{"upstream":{"url":"https://source.example/artifactory/models/","networks":["192.0.2.0/24"],"credential_ref":"source-models"},
 "cache":{"fresh_seconds":300,"negative_seconds":30,"stale_seconds":86400}}}
```

Point it at the remote repository's own folder. The proxy reads each
version's `model-manifest.json` there and admits a file only with the digest
the manifest gives. Cached versions serve an outage within `stale_seconds`
unless the origin requires revalidation. Loading from a JFrog Artifactory
origin has not been tested.
