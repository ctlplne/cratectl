# 0235. Serve NVIDIA NIM model files through the NGC download listing

Status: accepted. Follows the owner decision in ADR 0233 that NVIDIA NIM
uses an NGC proxy.

## Problem

An NVIDIA NIM container downloads its model from `api.ngc.nvidia.com`. It asks
for the files of one version and gets a signed URL for each, on another host.
JFrog proxies that API: the container is given another `NGC_API_ENDPOINT`,
`NGC_AUTH_ENDPOINT` and `NGC_API_SCHEME`.

The sources are JFrog's NIM repository guide, NVIDIA's public API reference
and anonymous reads of public models. NVIDIA's `ngcsdk` was not used: its
package metadata and its file headers state different licences.

## Decision

1. **Protocol.** `nvidia` repositories answer below `/nvidia/REPO`:
   - `GET v2/org/ORG[/team/TEAM]/models/NAME/VERSION/files`, with `path`,
     `page-size` and `page-number`, as NVIDIA documents it.
   - `GET token` returns the caller's own token after authenticating it. It
     creates no credential.
   - `GET`, and for hosted repositories `PUT`, of
     `v2/org/.../models/NAME/versions/VERSION/files/PATH`, and `PUT` of
     `.../versions/VERSION` with the file list, which publishes the version.
2. **Links.** A client may fetch a signed URL without its key. Each listed
   URL is therefore a sealed link that names the caller's credential and one
   file, for 24 hours. The link holds no authority: every use authenticates
   that credential again and applies current grants and policy.
3. **Proxies store no signed URL.** A proxy stores the paths and digests of
   a listing. It asks for a new URL when it fetches a file, and follows it
   only to a configured download source, without the NGC key. With no
   credential configured it reads NGC's public models only.
4. **Missing checksums stay visible.** NGC gives no SHA-256 for files of some
   older models. The proxy lists those as null too. It accepts such a file on
   the origin's TLS identity alone and keeps the origin's cache rules for it.
   A malformed checksum, a wrong digest or a listing that ends early is refused.
5. **Versions** follow ADR 0234: uploaded bytes belong to one model, one
   manifest publishes a version whole, one withheld file withholds the
   version, and a group fails closed at the first member that published the
   model. A group cannot contain a proxy.

JFrog offers NIM repositories as remote ones only. The hosted, group and
replication modes are cratectl's own, for models that a team builds itself.

No schema change is needed.

## Consequences

The container image is an OCI image and belongs in an OCI proxy of `nvcr.io`.

No NIM container has been run: that needs an NVIDIA account and acceptance of
its licence. NVIDIA does not document which token request a container makes,
or whether it sends its key with a signed URL. The endpoint accepts both.
