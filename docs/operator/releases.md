# Releases, stages and promotion

A release is an immutable manifest of exact artifacts. Stages are ordered;
each needs a number of approvals and maps source repositories to the hosted
repositories that receive promoted bytes, and can require evidence. Promotion
supports generic and Maven artifact files, PyPI distributions and npm
package versions. A promoted distribution keeps its validated metadata, so
the stage's PyPI index lists it and pip installs it from there. A promoted npm
version also becomes its package's `latest` dist-tag at the stage's
repository, and a rollback moves `latest` back, so `npm install PACKAGE`
installs the stage's current release.

1. An administrator defines stages:
   `PUT /api/v1/release-stages/staging {"position": 1, "required_approvals": 1, "targets": {"builds": "staging-repo"}}`.
2. A writer records a release:
   `POST /api/v1/releases {"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar"}]}`.
   The exact digests are recorded and the version can never be redefined.
3. Other writers decide it per stage:
   `POST /api/v1/releases/app/1.0/approvals {"stage": "staging", "decision": "approve", "reason": "..."}`.
   The release's creator cannot approve it, and one rejection denies promotion.
4. A writer with write access to the targets promotes it:
   `POST /api/v1/releases/app/1.0/promote {"stage": "staging"}`.
   cratectl verifies the stored bytes, re-checks approvals, stage order and
   current policy, and records the same bytes at the target repositories.
   Responses distinguish `release_pending`, `release_denied` and
   `release_failed`; denied and failed outcomes are kept on the release.
5. `GET /api/v1/releases/app/stages/prod` reports the stage's current release
   and re-checks it: `verified`, or `at_risk` with findings after a denial,
   deletion or changed bytes.
6. `POST /api/v1/releases/app/stages/prod/rollback {"version": "1.0"}` makes an
   earlier promoted version current again after re-checking it.

Promotion records bytes; it does not delete what an earlier promotion wrote,
and rollback changes which version the stage reports as current.

## Evidence gates

A stage can require evidence for every artifact in a release:

```json
{"position": 3, "required_approvals": 0, "targets": {"builds": "audited-repo"},
 "required_evidence": ["assessment", "build"]}
```

- `assessment`: the artifact's bytes are `allowed` in their source
  repository, by an administrator's decision or by a scan under the
  repository's vulnerability policy.
- `build`: a recorded build (`PUT /api/v1/builds`) produced those bytes.

Promotion stays `release_pending`, naming the missing evidence, until every
artifact has it, and a denial of the bytes makes it `release_denied`.
Evidence is checked when a release is promoted.

## Exporting and verifying release evidence

`GET /api/v1/releases/app/1.0/evidence` returns the release, the builds that
produced its artifacts and the original journal events that recorded its
creation, approvals, promotions and rollbacks. To verify it offline:

1. Export the journal with `cratectl journal-export` through a checkpoint.
2. Sign the checkpoint statement outside cratectl (for example with OpenSSL
   Ed25519) and keep the public key independently.
3. Download the release artifacts into `DIR/REPOSITORY/PATH`.
4. Run:

```sh
cratectl release-verify --evidence evidence.json --journal-file journal.jsonl \
  --journal-tenant acme --journal-through 1234 --journal-through-hash <sha256> \
  --checkpoint-file checkpoint.json --checkpoint-signature-file checkpoint.sig \
  --checkpoint-key-file signer-public.pem --artifacts DIR
```

The command checks the manifest digest, that every evidence event is the
original event in a hash chain ending at the signed checkpoint, that the
events record this manifest, each approval and each promotion, and that the
artifact files have the manifest digests. It proves what cratectl recorded; it
does not prove that deployed copies are still running.
