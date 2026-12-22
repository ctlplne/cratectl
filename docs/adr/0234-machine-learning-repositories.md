# 0234. Serve machine learning repositories to the FrogML client

Status: accepted. Follows the owner decision in ADR 0233 that ML
repositories expose a FrogML-compatible API.

## Problem

Teams publish models and datasets with JFrog's FrogML SDK. Its protocol
starts an upload, stores files one by one, and then sends a manifest that
names each file by path, size and SHA-256. The manifest carries no proof of
who uploaded those bytes.

## Decision

1. **Protocol.** `ml-repository` repositories answer under `/artifactory`,
   the path the client builds itself:
   - `POST api/machinelearning/REPO/KIND/NAME/start-transaction[/VERSION]`
   - `PUT REPO/FOLDER/NAME/tmp/VERSION/TRANSACTION/{files,dependencies,code}/PATH`
   - `PUT api/machinelearning/REPO/KIND/entity-manifest/NAME/VERSION/TRANSACTION`
   - `GET` of the same manifest path without the transaction, and of
     `REPO/FOLDER/NAME/VERSION/{files,dependencies,code}/PATH`

   KIND is `model` or `dataset`. NAME may have one namespace. The words
   `tmp`, `objects`, `files`, `dependencies`, `code` and `start-transaction`
   name neither an entity nor a version, so every path has one meaning.
2. **Uploaded bytes belong to one model.** A file is stored as an object of
   its own model or dataset, addressed by digest, and no route serves it. A
   manifest may name only objects of that same model in that same
   repository. A checksum deploy succeeds only for those. Neither can
   therefore reveal, or claim, bytes that another repository or tenant holds.
3. **One commit.** The manifest row makes a version visible with all its
   files. A version never changes. An upload may commit for 24 hours after it
   starts. The transaction number is a time, not a secret, and grants nothing.
4. **Policy covers the whole version.** A version is served only while its
   manifest and every file are allowed. Denying one file withholds the
   version rather than serving part of a model.
5. **Groups** serve a model from the first member that ever published it, and
   fail closed there. **Proxies** read `VERSION/KIND-manifest.json` below the
   remote repository's folder, and admit a file only with the digest that
   manifest gives. A group cannot contain a proxy.
6. **Nothing is loaded.** The server parses the JSON manifest and hashes
   bytes. It never imports, deserializes or runs a model or its code.

No schema change is needed.

## Consequences

Retention retires a version's manifest. Its objects may be shared with other
versions, so they stay until an operator retires them. An upload that never commits leaves its objects behind in the
same way, hidden and counted against the quota.

Registering a model in JFrog ML is a separate hosted service. Clients pass
`register_in_jml=False`, or the SDK finds no account and skips it. A file name
with a percent sign, question mark, number sign, semicolon or backslash is
refused, because the client cannot download it again.
