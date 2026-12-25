// SPDX-License-Identifier: BUSL-1.1
package store

import "strings"

// EventKinds are the kinds of journal records that a notification endpoint can
// receive (ADR 0256). One that ends with a dot stands for a family whose last
// part is an outcome, such as storage.sweep.succeeded. The records of jobs and
// of notifications themselves are not among them: a delivery makes such
// records, and would announce itself for ever.
//
// A test compares the list with the source.
var EventKinds = strings.Fields(`
agent.plugin.published
ansible.collection.published ansible.role.published ansible.signing.published
apk.index.published apk.package.published
apt.package.published apt.release.published
artifact.hold_case.changed artifact.lifecycle.changed artifact.manual-decision
artifact.properties.changed artifact.published artifact.quarantined artifact.sbom.attached
artifact.scan.matured artifact.scan.requested artifact.scanned artifact.vex.attached
bazel.module.published bazel.patch.published
bower.package.published
build.recorded
cargo.crate.owners.changed cargo.crate.published cargo.crate.yank.changed
chef.cookbook.published
cocoapods.pod.published
composer.package.published
conan.file.published conan.files.removed
conda.package.published
cran.package.published
git-lfs.object.published
git_lfs.lock.created git_lfs.lock.deleted
go.checksum.legacy.reviewed go.export-set.changed go.export-set.created go.export.changed
go.export.created go.export.retired.created go.module.published go.requirement-export.created
helm.chart.published helm.provenance.published
hex.group_index.published hex.resource.published
hold.matter.changed hold.matter.operation. hold.matter.target
huggingface.branch.created huggingface.commit.created huggingface.object.published
huggingface.repository.created huggingface.tag.created
identity.directory.changed identity.directory.login identity.emergency_access identity.exchanged
identity.issued identity.oidc.configured identity.passkey.registered identity.passkey.removed
identity.provisioned identity.revoked identity.rotated identity.saml.configured
identity.sessions.revoked identity.signed_in identity.workload_policy.changed
intelligence.feed.changed intelligence.snapshot.imported intelligence.snapshot.stale
jetbrains.plugin.published
luarocks.rock.published
maintenance.lease.recovered maintenance.reconciliation.
maven.snapshot.published
metadata.replaced
ml.object.uploaded ml.version.published
nix.object.published
npm.tag.changed npm.version.published
nuget.catalog.rebuilt nuget.package.listing.changed nuget.package.published
nvidia.object.uploaded nvidia.version.published
oci.manifest.published oci.reference.deleted oci.upload.cancelled oci.upload.created
oci.upload.operation.released oci.upload.operation.started oci.upload.progress
opkg.package.published opkg.signature.published
p2.file.published
policy.changed
projections.rebuild.requested
proxy.cache.expired proxy.retrieval.
pub.version.published
puppet.release.published
python.distribution.published python.yank.changed
queue.policy.changed
release.bundle.signed release.created release.decided release.distribution.acknowledged
release.distribution.opened release.distribution.withdrawn release.promoted release.promotion.
release.rolled_back release.stage.changed
replication.conflict.resolved replication.entry.applied replication.schedule.changed
replication.tags.applied replication.tags.pruned
repository.configuration.changed repository.created repository.grant.changed
repository.labels.changed repository.lifecycle.changed repository.owner_teams.changed
repository.owners.changed repository.path_grants.changed repository.purge.applied
repository.purge_schedule.changed repository.purge_schedule.disabled repository.quota.changed
repository.rescan.requested repository.retention. repository.scans.evaluated
repository.signature_policy.changed repository.template.changed repository.template.deleted
repository.vulnerability_policy.changed
rpm.package.published rpm.repodata.published
rubygems.gem.published
scim.group. scim.roles.updated scim.user.
skills.version.published
storage.bucket.repaired storage.cas.reclaim.requested storage.cas.reclaimed
storage.cas_reclaim_schedule.changed storage.cas_reclaim_schedule.disabled
storage.cas_reclaim_schedule.finished storage.inventory. storage.repair.installed
storage.repair.requested storage.repair.source.accepted storage.schedule.admitted
storage.schedule.configured storage.schedule.deferred storage.staging.reclaim.requested
storage.staging.reclaimed storage.sweep. storage.tier.evicted storage.tier_schedule.changed
storage.tier_schedule.disabled
swift.release.published
tenant.export.started
terraform.module.published terraform.provider.published
vagrant.box.published
vcs.tags.published
vsix.extension.published
vulnerability.waiver.changed vulnerability.waiver.deleted vulnerability.waiver.expired
`)
