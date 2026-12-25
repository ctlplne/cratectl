# Releases, stages and promotion

A release is an immutable manifest of exact artifacts. Stages are ordered;
each needs a number of approvals and maps source repositories to the hosted
repositories that receive promoted bytes, and can require evidence. Promotion
supports generic and Maven artifact files, PyPI distributions, npm
package versions, OCI images, Helm charts, RubyGems gems, Composer
packages, conda packages, Cargo crates, NuGet packages, Go modules, Dart
packages, Ansible collections and roles, LuaRocks rocks, Terraform modules and
provider versions, Swift
packages, CRAN source and binary packages, CocoaPods pods, Bazel modules,
Chef cookbooks, Conan packages, Puppet modules, Vagrant boxes, Bower
packages, Git LFS objects, agent skills, Nix store paths, Hugging Face
model and dataset revisions, and VCS tags. A promoted
distribution keeps its validated
metadata, so the stage's PyPI index lists it and pip installs it from there.
A promoted npm version also becomes its package's `latest` dist-tag at the
stage's repository, and a rollback moves `latest` back, so `npm install
PACKAGE` installs the stage's current release. OCI images are described
under [OCI images](#oci-images).

A package of one of these index-derived formats must be one its hosted
index can list. Promotion copies it with its validated metadata, so the
stage's index lists it: `index.yaml`, the gem index, Composer metadata,
`repodata.json`, the sparse Cargo index, the NuGet registration, the Go
version list, the Pub package listing, the Galaxy collection index, the
LuaRocks manifest, the Terraform module and provider versions, the Swift
release list, a CRAN `PACKAGES` index, the CocoaPods CDN index, the Bazel
module metadata, the Supermarket universe, the Conan revision lists, the
Forge's module releases, the Vagrant box catalog, the Bower registry, the
skill registry or the Nix cache. A Swift release keeps any publisher signature, and the stage's own
signature policy decides whether it is served. A Helm chart's
provenance file joins the release as evidence (`evidence_for`) and is
promoted with the chart, so `helm pull --verify` works against the stage.
These clients choose the highest version an index lists that satisfies the
request. So a rollback changes the stage's current release, but not what
they install by default.

Some formats carry more than one file per version or keep state beside it:

- A Go module version is its ZIP, `go.mod` and `.info` together. A release
  that names any of them (for example `example.com/lib/@v/v1.0.0.zip`)
  records all three, and they must agree on the version's digests.
- A LuaRocks rock brings its version's rockspec, as hosted publication
  requires, so a release can name just `words-1.0-1.src.rock`.
- A pod version is its source archive and its podspec. A release that names
  either records both.
- A Conan revision is its `conanmanifest.txt` and every file that manifest
  binds, with the digests it bound. A package revision also needs its recipe
  revision. A release that names any file of a package revision (for
  example its manifest) records both whole revisions.
- An Ansible collection's signature joins the release as its evidence
  (`evidence_for`) while the source serves it, and is promoted with it. A
  repository's signing key is never released. The stage lists the
  signature, so `ansible-galaxy collection install
  --required-valid-signature-count` verifies it, once the stage's
  administrators publish a key with the same ID.
- A Bower version is its tarball and the git objects of its commit, which
  stock bower fetches. A release that names the tarball records exactly
  those objects, so other versions stay behind.
- A Nix store path is its `.narinfo` and the NAR it names. Name each store
  path of the closure you release by its `.narinfo`; a NAR alone is
  refused.
- A skill's slug belongs to its first publisher at each repository. A
  version promoted to a stage where another owner holds the slug fails
  with `release_conflict`. One new to the stage brings its source owner.
- A Git LFS object is named by its path, `objects/OID[0:2]/OID[2:4]/OID`.
- A VCS tag is named by its reference, `NAME.git/refs/tags/TAG`. The
  release records the tag and its closure: every object the tag reaches, up
  to its whole history, at most 100,000 objects (ADR 0183). The closure is
  kept beside the manifest, which records its object count and digest. An
  object named alone is refused. Promotion re-checks every object under
  current policy, so a denied object stops it, then copies the closure with
  the tag. Stock git then clones the tag from the stage with its real object
  names and signatures. A release bundle carries the closure too (ADR 0186;
  see [distributing releases](distribution.md)).
- A Terraform provider version is all of its files: every platform zip,
  `SHA256SUMS`, its signature, the publisher's key and the registry
  manifest. A release that names any of them records the whole version.
  A hosted repository's name is its provider namespace, so promotion
  records the same bytes under the stage's namespace (ADR 0179): a
  provider released from `builds` installs from the stage `prod` as
  `HOST/prod/TYPE`, with the digests the publisher signed. A proxied
  provider keeps its upstream namespace and cannot be released.
- A Hugging Face entry is one revision of a hosted model or dataset
  repository. Name it as `hf/models/NAMESPACE/NAME/revision/REVISION` (a
  branch, tag or commit ID), which resolves to its commit when the release
  is created, or as its commit `hf/models/NAMESPACE/NAME/commits/ID.json`.
  The release records the commit and every object it names. It names one
  revision per repository; an object or tag alone is refused. Promotion
  carries the revision, not its branch's history (ADR 0178): the commit
  keeps its ID, so `hf download NAMESPACE/NAME --revision ID` works at the
  stage, and earlier commits are not copied. The commit's branch at the
  stage resolves to its newest commit there, which is the promoted one when
  it is new to the stage. A rollback changes the stage's current release
  but not the branch, so pin a release's commit to download it.
- Promotion carries each entry's artifact properties to the stage, keeping
  any value the stage already has for a key. A Bazel module's yank state is
  such a property.
- A NuGet package keeps its listing state, and a crate its yank state.
- A crate new to a stage's registry brings its owners from the source, so
  only they can publish or yank further versions there. A registry holds one
  spelling of a crate name (`foo-bar` or `foo_bar`). If the stage already
  spells it differently, promotion fails with `release_conflict` and the
  failure is kept on the release. Different bytes at a promoted coordinate
  fail the same way.

Debian, RPM and Alpine packages are not promotable yet. Their signed
package indexes are the customer's to publish, because cratectl does not
sign.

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
   Responses distinguish `release_pending`, `release_denied`,
   `release_failed` and `release_conflict`; denied, failed and conflicting
   outcomes are kept on the release.
5. `GET /api/v1/releases/app/stages/prod` reports the stage's current release
   and re-checks it: `verified`, or `at_risk` with findings after a denial,
   deletion or changed bytes.
6. `POST /api/v1/releases/app/stages/prod/rollback {"version": "1.0"}` makes an
   earlier promoted version current again after re-checking it.

Promotion records bytes; it does not delete what an earlier promotion wrote,
and rollback changes which version the stage reports as current.

## Files that a release needs

A release can be promoted, distributed or rolled back to only while its files
are served ([ADR 0257](../adr/0257-releases-keep-their-files.md)):

- A [retention policy](retention.md) does not retire a file that a release
  names, or the rest of its version. Its status is `referenced`. In the
  repository of a stage, the same holds for the release that the stage serves
  now. Copies of earlier releases follow the policy.
- A [purge](storage-inventory.md) never takes such a file, nor a copy that any
  promotion made. It counts them as `referenced`.
- A person can still delete one. The preview says how many releases need it,
  and `GET /api/v1/releases/NAME/stages/STAGE` reports `at_risk` with the file.
- Restore the file to use the release again. A rollback names the files that are
  missing.

## OCI images

A release names an image manifest in a hosted OCI repository as
`IMAGE/manifests/TAG` or `IMAGE/manifests/sha256:DIGEST`:

```json
{"name": "app", "version": "1.0.0", "artifacts": [{"repository": "oci-builds", "path": "app/manifests/1.0.0"}]}
```

A tag resolves to its digest when the release is created, so the release
records exact bytes. The image's evidence comes with it as extra manifest
entries marked `evidence_for`. Evidence means its OCI referrers (cosign 3
signatures and attestations, SBOMs and other subject-bound artifacts) and
the manifests its cosign 2 `sha256-DIGEST.sig`, `.att` and `.sbom` tags
name. Each entry records the digest it had when the release was created,
and evidence that current policy withholds is left out. A release names
one image manifest per image; name an index to release several platforms.

Promotion verifies the stored bytes of every blob and manifest in each
image's graph. It then records the graph and its evidence at the stage's
OCI repository under the same image name. There it tags the image with
the release version, with `+` written as `_`, and with `latest`; it also
recreates the cosign tags. A version or cosign tag that already names
another manifest at the target is refused rather than moved. A rollback
moves `latest` back.

Because the signatures travel with the image, a signature policy on the
stage's repository applies to the promoted image, and `cosign verify`
works against the stage. The stage's current release is reported
`at_risk` if any promoted manifest or evidence is removed. Evidence gates
apply to the image, not to its evidence entries. Release bundles for
distribution carry generic and Maven files only.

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

`GET /api/v1/releases/app/1.0/evidence` returns:

- the release;
- the builds that produced its artifacts;
- `assessments`: for each artifact, its current content decision, its scan
  under the repository's vulnerability policy as last evaluated, and the
  digests of its attached SBOMs and VEX document;
- `attestations`: the signatures, attestations and provenance files the
  manifest holds as evidence, with their kind, artifact type and predicate
  type;
- the original journal events that recorded the release's creation,
  approvals, promotions and rollbacks, and the scan, SBOM and VEX records of
  its artifacts.

Release and assessment events are found through indexes rather than by
reading the whole journal. A bundle holds the newest 256 builds and counts the
others in `builds_omitted`. It holds at most 5,000 events and 48 MiB; a larger
release must be split. To verify it offline:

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

The command checks:

- the manifest digest;
- that every evidence event is the original event in a hash chain ending at
  the signed checkpoint;
- that the events record this manifest, each approval and each promotion;
- that each included scan, SBOM and VEX document was journaled for that
  artifact's exact bytes;
- that each attestation is an evidence entry of the manifest;
- that the artifact files have the manifest digests.

A scan's decision is reported as evaluated at export. Later re-evaluation,
such as stale intelligence or an expired waiver, may have changed it since
the scan was recorded. The command proves what cratectl recorded; it does
not prove that deployed copies are still running.
