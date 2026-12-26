# cratectl execution status

Execution is active following the owner's 2026-12-15 resume. The amended
goal covers 450 capabilities, 41 format families, 14 export cases, seven
environments and every later stage. Both commit identities must be
imfeelingtheagi on main. The owner authorized GitHub CI for this work.
Broad readiness, security and packaging remain unqualified.

## 2026-12-26 progress

328 capabilities are verified at their recorded candidates, 116 are
implementing, 2 are planned and 4 are implemented pending verification.
The planned ones wait on the owner: Windows hosts and licensed comparator
systems.

- **[A full disk](evidence/2026-12-26/full-disk-local.json).** What has no room is refused with the reason, and nothing is
  lost. A part of the disk stays free for a database beside it, the metrics show how full
  it is, and beside a bucket the server makes room by itself (ADR 0266).
  [The guide](docs/operator/disk-space.md) says how to make room. Local evidence only.
- **[Clients say why](evidence/2026-12-26/refusals-local.json).** npm had printed `[object Object]` for a refusal, and ORAS,
  Helm, Maven and dotnet a status alone. Each protocol now gets the reason where its
  clients print it (ADR 0267, DEFECT.0302). Local evidence only.
- **[No false alarm about damage](evidence/2026-12-26/bucket-care-local.json).** After a restore with an incomplete
  configuration every object under a missing key had been reported as damaged. The key is
  named now, and a broken connection to the bucket is no damage either (DEFECT.0300).
  Uploads that a killed server left in the bucket are given up (ADR 0268). Local evidence
  only.
- **[A cluster is upgraded one server at a time](evidence/2026-12-26/rolling-upgrade-local.json).** Servers and the worker of
  `2b52270` were replaced under load, and one went back. No request failed.
  [The guide](docs/operator/cluster.md) has the steps. Local evidence only.
- **[The console on slow machines](evidence/2026-12-26/console-amd64-trial.json).** Journeys in Firefox and WebKit had failed on
  GitHub's machines. A slow machine was taken for the cause at first, which was wrong:
  the console moved the focus a moment after a view had changed, and whoever was typing
  by then lost it (DEFECT.0297). After that repair one check was left, and it was right as
  well: a source setting that was changed right after its form had appeared was lost
  without a word (DEFECT.0304). Three more faults were found on the way (DEFECT.0296,
  DEFECT.0298, DEFECT.0305).
- **[The console with the keyboard, narrow and zoomed](evidence/2026-12-26/accessibility-use-local.json).** A new journey goes through
  every view and dialog in three engines. It found areas without a mark for the focus
  (DEFECT.0306) and names that were cut off on a narrow screen (DEFECT.0307).
  [A list](docs/qualification/accessibility.md) names each criterion of WCAG 2.2 A and AA and what checks it.
  Local evidence only.
- The campaign at `e957f89` stopped after four minutes, because the fake bucket of a new
  test shared data between two threads. The product was not at fault. By then the console
  had passed in every engine on both architectures, and so had macOS, the systemd
  services, the offline media and the scans of the images.
- The first campaign at `84c28a1` stopped at that console and at a test of live backups
  that compared two moments. Everything else passed, with macOS, both halves of the
  integration suite, the scan of the images and media with the newer PostgreSQL image
  among it.

## 2026-12-25 progress

- **[Campaign accepted at `2b52270`](evidence/2026-12-25/github-2b52270-exact-accepted.json).** All 53 jobs of 20 workflows
  passed at their first attempt, macOS with Xcode among them, with 853 server tests on
  amd64 and 844 on arm64, each plainly and under the race detector. 14 more
  capabilities are verified: Swift with Xcode, retention of CocoaPods, OpenID
  Connect, service credentials, search across repositories, cache freshness,
  versioned and locked object stores, the console's setup texts, the conformance
  suite and both license boundaries. Collection and disconnected sites were held
  back for faults that are described below or still being repaired.
- **[A tenant as a file](evidence/2026-12-25/tenant-manifest-local.json).** One manifest describes repositories with their
  access and policies, templates, release stages, webhooks, queues and sign-in.
  `cratectl configuration-plan` shows what differs, and `configuration-apply` makes exactly the
  approved changes, or none if somebody has changed the tenant since (ADR 0265).
  Terraform and OpenTofu have it as a resource. An agent can plan a change, but
  apply only what a person has read and approved. [The guide](docs/operator/configuration.md)
  has an example. Local evidence only.
- **[The whole suite on GitHub](evidence/2026-12-25/trial-runs-686aa88e.json).** A trial of the new state failed at two tests
  that were wrong, one of which then waited for itself for more than an hour. Both
  are repaired. The race detector had come within 15 minutes of the limit of three
  hours, so each integration job now runs in two parts, which a campaign counts
  together.
- **[A newer PostgreSQL image](evidence/2026-12-25/image-scan-local.json).** The evaluation, the offline media and the workflows
  use the current official image of PostgreSQL 16.16, which has 79 known
  vulnerabilities instead of 130. cratectl's own image has none. Media made with
  earlier images still verify. A campaign now needs a scan of the images too. Local
  evidence only.
- **[More clients, and what they found](evidence/2026-12-25/more-clients-local.json).** nuget.exe, Chocolatey,
  Chef's knife, conda and mamba, Codex with plugins, and JFrog's client for files and
  builds now work with a repository, a proxy and a group where the format has them
  (ADR 0259, ADR 0260). Chocolatey had found no package (DEFECT.0287), knife could not
  search or install (DEFECT.0288), and JFrog's client left empty files (DEFECT.0290).
  Its builds are recorded with their files, their source and what they were made from.
  Local evidence only.
- **[Downloads side by side](evidence/2026-12-25/parallel-downloads-local.json).** conda could not create an environment
  through a proxy. If a source forbids resting on earlier answers, as cratectl does,
  each request voided the answer that the others had got (DEFECT.0291), and an
  unchanged index looked new every time, because its entries were written in random
  order (DEFECT.0292). A burst of requests now shares one answer (ADR 0261), and one
  cratectl can be the source of another for CRAN and Composer as well.
  Local evidence only.
- **[The database fails over](evidence/2026-12-25/cluster-failover-local.json).** With the database's machine killed during
  publications, two nodes went on with its standby after 0.7 seconds. All
  acknowledged files were there, and the same held on the way back. A node that loses
  its network to the database or the bucket says so and recovers by itself. One whose
  bucket fell silent had held requests for up to two hours (DEFECT.0293, ADR 0262).
  One machine, local evidence only.
- **[A tenant can leave](evidence/2026-12-25/tenant-export-local.json).** `cratectl export` makes a folder with every file, record
  and the journal, and `export-verify` checks it without a server (ADR 0264). pip, npm, Go and
  container tools read the folder as it is. [The guide](docs/operator/export.md) describes the form. Local
  evidence only.
- **[Teams have access](evidence/2026-12-25/team-grants-local.json).** A grant can name a group that the identity
  provider keeps through SCIM (ADR 0263). Whoever joins or leaves it gains or loses the
  access with the next request, for downloads, lists and searches of every format. An
  administrator or owner can see who has access, also in the console. Local evidence
  only.
- **[A backup of a running installation](evidence/2026-12-25/live-recovery-local.json).** It can be restored to a chosen
  moment, for example before a mistake, and with a second copy of the database's log a
  lost disk loses nothing that was acknowledged. [The guide](docs/operator/live-recovery.md) has both.
  Local evidence only.
- **[System services](evidence/2026-12-25/system-services-local.json).** Two units for systemd and [a guide](docs/operator/systemd.md) make an
  installation of one Linux machine: it starts with the machine, comes back after a
  crash, upgrades with half a second of interruption and goes back. The services can
  write to their own folder only. Local evidence only.
- **[Wider tests](evidence/2026-12-25/restart-more-formats-local.json).** Kills and contested uploads are now tested for Composer,
  NuGet, CRAN, Chef and APT too, and nine journeys of the object store also run on
  [SeaweedFS](evidence/2026-12-25/second-object-store-local.json). The console's workflows pass in WebKit; a new workflow will run them
  in Firefox and WebKit on both architectures. Its [first trial](evidence/2026-12-25/trial-runs-4c0e2379.json) failed for
  want of ORAS, which it installs now. In the second, Firefox kept a message about a
  missing entry open over the page, where it took the next click (DEFECT.0295). That is
  repaired. The systemd journey passed on both architectures.
- **[Releases keep their files](evidence/2026-12-25/releases-keep-files-local.json).** A retention policy had retired files that
  releases name, also those that a stage was serving, and a purge made that final
  (DEFECT.0286). Policies and purges now leave them (ADR 0257). Deleting one by hand
  stays possible, says how many releases need it, and can be undone. Local evidence
  only.
- **[Holds for every format](evidence/2026-12-25/holds-every-format-local.json).** Hold cases, and matters that a second
  administrator reviews, had taken only container images. They now take files of any
  format in one matter (ADR 0258). Local evidence only.
- **[The license](evidence/2026-12-25/license-grant-local.json).** The owner chose BUSL-1.1 with conversion to
  MPL-2.0 four years after each release, similar to trstctl. [LICENSE](LICENSE) has
  the grant. Production use is free at any size and without a license key;
  hosting cratectl for others and competing products need a commercial license.
  [The record](docs/licensing.md) says what differs from trstctl's text. Nothing is
  published by this.
- **[Requests can be repeated](evidence/2026-12-25/repeatable-changes-local.json).** 41 management changes ignored the
  `Idempotency-Key` that the console, the Go client and the agents sent, so a
  repeat made the change again or undid a later one (DEFECT.0270). Every change now
  gives its first answer again (ADR 0254). The API description was incomplete
  (DEFECT.0273). The server now embeds and serves it, and answers only what it
  describes. The tests for this also found that a writer without a grant could
  withdraw a release's distribution, and that an edge got nothing new after 1,000
  releases (DEFECT.0271, DEFECT.0272). Local evidence only.
- **[Bounds that hid something](evidence/2026-12-25/bounded-lists-local.json).** One release of 1,000 files stopped the
  export of a tenant's journal for good, because its record was larger than the
  export allowed (DEFECT.0277, ADR 0255). Release evidence was refused offline after
  64 later scans, builds could not find their files among many that the caller may
  not read, and a waiver could take another's place (DEFECT.0274 to DEFECT.0276).
  Local evidence only.
- **[Webhooks for every change, and work that does not wait](evidence/2026-12-25/webhooks-and-lanes-local.json).** A webhook can
  receive any kind of change, by name, family or repository (ADR 0256). A receiver
  that did not answer had delayed every tenant's index, and storage work had waited
  behind a migration's checks; each kind of work now has slots of its own
  (DEFECT.0280, DEFECT.0281). Claiming a job beside 100,000 others took half a
  second and takes 0.1 milliseconds now (DEFECT.0282). Records of generic and
  Maven publications did not name their repository (DEFECT.0279). Local evidence
  only.
- **[The audit journal answers what was served](evidence/2026-12-25/audit-records-local.json).** From a file's SHA-256
  alone, an administrator can find who got it, where it came from, the policy and
  the intelligence that allowed it, who released it and what a site acknowledged.
  Changes of policies and sign-in providers had been journaled without what they
  were changed to; a group that became administrators left no trace (DEFECT.0283).
  Local evidence only.
- **[Maintenance requests can be sent again too](evidence/2026-12-25/maintenance-changes-local.json).** Every operation
  that takes a key is now tried twice, with the state moved on in between. A
  repeated tiering request had moved more files without a record (DEFECT.0284).
  Records of deletions, holds, sources and retention did not name their
  repository, so webhooks for single repositories never got them (DEFECT.0285).
  Local evidence only.
- **[Campaign accepted at `0fd67eb`](evidence/2026-12-25/github-0fd67eb-exact-accepted.json).** All 52 jobs of 19 workflows
  passed at their first attempt, with 849 server tests on amd64 and 840 on
  arm64, each plainly and under the race detector. 12 more capabilities are
  verified: Go proxies, groups, replication and access rules, metrics, access rules with a
  JetBrains IDE and the JFrog CLI, migration from Pulp, code analysis,
  license policy, the race gate and the fuzz gate. LEGAL.CLIENT-MPL is not:
  that candidate's archives lacked the notices described next.
- **[License notices in both programs](evidence/2026-12-25/license-notices-local.json).** The Linux archives held programs
  without the license texts of the Go modules inside them. Both programs now
  carry and print them, and the packager refuses one with a module that they
  do not name (ADR 0252). Local evidence only.
- **[Selectors for Composer, Conan, Hugging Face and Terraform](evidence/2026-12-25/package-selectors-more-formats-local.json).** An actor can
  now be given one package of a restricted repository of these formats too
  (ADR 0253). Helm and RubyGems need an index for each reader first. Local
  evidence only.
- **[Every parser fuzzed for 90 seconds](evidence/2026-12-25/fuzz-long-local.json).** 116 targets read 78 million inputs
  on this Mac. The only failure was a fault in a test, which is repaired.
- **[Campaign accepted at `9db54a1`](evidence/2026-12-24/github-9db54a1-exact-accepted.json).** All 52 jobs of 19 workflows
  passed at their first attempt, with 842 server tests on amd64 and 833 on
  arm64, each plainly and under the race detector. 37 more capabilities are
  verified: hosted, proxy and group use of npm, PyPI, generic, Maven and
  OCI, eight lifecycles, access rules, searches and five quality gates.
  QUAL.RACE is not: the Terraform provider's tests had run without the race
  detector. CI now runs them with it.
- **[Campaign lost to an outage at Adoptium](evidence/2026-12-25/adoptium-api-offline.json).** At `40117cd` CI could
  not install Java: Adoptium had taken its API offline during a security
  incident. The Java builds that the accepted campaign and this project used
  are unchanged since October and November. CI now takes the JDK by a pinned
  SHA-256 and no longer asks that API (DEFECT.0268).
- **[A conformance suite that anyone can run](evidence/2026-12-25/conformance-suite-local.json).** `integrations/conformance`
  checks a running installation with stock clients of eight formats, from
  its address and an administrator's token alone. It has its own version,
  report and guide, and a plugin author can add a format in one file. It
  finds planted faults. Local evidence only.
- **[Selectors for Go, Cargo and NuGet](evidence/2026-12-25/package-selectors-local.json).** An actor can now be given
  one package of a restricted repository of these formats (ADR 0251). The
  journey passed in the campaign accepted at `0fd67eb`.
- **The campaign verifier had not learned schema 23 (DEFECT.0267).** The
  first campaign to reach acceptance since then showed it. No check was
  removed. The fix had to be pushed first, so CocoaPods and Swift on macOS
  wait for the next candidate.
- **[Go proxies are open](evidence/2026-12-25/go-proxy-local.json).** A Go repository can now fetch from
  `proxy.golang.org` or another module proxy, and checks every module
  against the checksum database that it names. The go command can work with
  cratectl as its only source, because cratectl relays that database. Trials
  with public modules found six gaps that the closed code had not shown; all
  are repaired. Large graphs take two to four times as long as directly when
  nothing is stored yet (ADR 0249 and 0250). Verified at `0fd67eb`.
- **[Access rules with four more clients](evidence/2026-12-25/access-journeys-more-formats-local.json).** dotnet, the go command,
  the JFrog CLI and a JetBrains IDE behind a gateway passed the journey that
  Maven, ORAS and Cargo passed before. Verified at `0fd67eb`, except NuGet,
  which has other work open.

## 2026-12-24 progress

- **[Security tests listed by area](evidence/2026-12-24/security-tests-by-area-local.json).** `make security` now runs
  56 tests for the 12 areas the goal names. New ones try all 191 API
  operations as outsiders, race refusals on two servers, and look for
  credentials in logs and tables. They found that release stages named
  private repositories to other members of the tenant (DEFECT.0266,
  repaired), so RELEASE.STAGES is implementing again.
- **[Campaign lost to a hiccup of the public Galaxy](evidence/2026-12-24/ci-6bdf64a-public-galaxy.json).** One of 839 tests
  failed at `6bdf64a`. 22 public journeys are now repeated, at most twice
  and visibly, if the public registry itself failed.
- **[Vulnerable gRPC in the Terraform provider](evidence/2026-12-24/unscanned-modules-local.json).** CI scanned the
  main Go module only. The provider called four known vulnerabilities
  (DEFECT.0265). It is updated, and CI scans every module and lock file.
- **[cargo search reaches the upstream](evidence/2026-12-24/cargo-upstream-search-local.json).** A Cargo proxy can
  now pass searches on, as npm proxies can. A group shows each crate as a
  download would get it. Passed on macOS and in a Linux container.
- **[npm search through groups repaired](evidence/2026-12-24/ci-7879373-npm-group-search.json).** The new npm search
  failed for callers who may not read a member of the group (DEFECT.0264).
  That lost the campaign at `7879373`. The existing suite found it, and had
  not been run before the push.
- **[Campaign lost to a GitHub runner's own proxy](evidence/2026-12-24/ci-44a85fe-runner-proxy.json).** One of
  834 race tests failed at `44a85fe` on amd64. Some runners now send
  api.github.com through a proxy at 127.0.0.2, which cratectl rightly
  refuses until an operator approves it. The test now does so there.
- **[npm search reaches the upstream](evidence/2026-12-24/npm-upstream-search-local.json).** `npm search` through a
  proxy found only what somebody had fetched. A proxy can now pass searches
  on, and shows only what it would serve. Passed on macOS and in a Linux
  container.
- **[Access rules with Maven, ORAS and Cargo](evidence/2026-12-24/access-journeys-local.json).** One journey takes
  each client through grants, groups, tenants, denials and revoked
  credentials across killed daemons. Passed on macOS and in a Linux
  container.
- **[Every parser is fuzzed](evidence/2026-12-24/fuzz-every-parser-local.json).** 34 packages that read untrusted
  archives and metadata had no fuzz target. All have one now, with four
  more for signatures, paths, inventories and requests. No product defect
  was found. macOS only.
- **[Two more campaigns lost](evidence/2026-12-24/ci-5905fc0-lost.json).** A new Maven test relied on a folder
  that a new machine does not have, at `5905fc0` and `7ba0343`. It now
  passes in a new Linux container.
- **[First Linux run of schema 23](evidence/2026-12-24/ci-7f5f991-first-linux-failures.json).** 813 server tests passed on
  arm64 and two failed, both through what the tests expected. The campaigns
  at `7f5f991` and `5905fc0` are lost with them.
- **[Protection against dependency confusion](evidence/2026-12-24/protected-hosted-names-local.json).** A stranger's higher
  version of a private name could reach builds through npm, PyPI, Maven, Go
  and OCI groups unless somebody had reserved the name. A group can now
  protect every name its hosted members publish. Shown with stock npm, pip,
  Maven and ORAS on macOS; Linux remains.
- **[Lifecycle of more formats](evidence/2026-12-24/package-lifecycle-holds-local.json).** NuGet and Composer versions
  passed the same journey. The Conda, CRAN, agent plugin, editor extension
  and JetBrains journeys now include a hold. Local macOS only.
- **[Campaign at `7f5f991` lost](evidence/2026-12-24/ci-7f5f991-download-refused.json).** A server refused one download of a
  build tool, so the candidate cannot be accepted. CI downloads now retry
  after any error.
- **[Retention for Maven and Cargo](evidence/2026-12-24/foundation-lifecycle-local.json).** They were the last formats
  with versions that accepted no retention policy. A hold on one file now
  keeps its whole version. Generic, npm, PyPI, Maven and Cargo versions went
  through retirement, restore, a hold, purge and collection with stock
  clients. Passed locally on macOS; Linux remains.
- **[Purging container images](evidence/2026-12-24/image-purge-local.json).** Retired images, layers that
  nothing names and the chunks of ended uploads can now be collected.
  Three defects were repaired: sweeps called collected bytes missing
  (DEFECT.0261), old chunks stayed for ever (DEFECT.0262) and purged
  content counted against the quota (DEFECT.0263). Passed locally on macOS;
  Linux remains. STORE.QUOTAS returns to implementing until a campaign
  includes the repair.
- **[Campaign accepted at `f7d9d94`](evidence/2026-12-24/github-f7d9d94-exact-accepted.json).** The hosted verifier
  accepted 53 jobs in 20 runs, all on their first attempt. Reviews against
  it verified 13 capabilities: SAML, revocation, tenant isolation in the
  database, publication, ownership, source rules, deletion, restore and
  three access rows. npm, PyPI and generic repositories wait for the
  repair of DEFECT.0259 to reach a campaign.
- **[Campaign accepted at `e092eee`](evidence/2026-12-23/github-e092eee-exact-accepted.json).** The hosted verifier
  accepted 53 jobs in 20 runs, all on their first attempt. Reviews against
  it verified 22 capabilities, among them all of Hex and the machine
  learning repositories. npm, PyPI and SAML each lack one named item.
- **[NVIDIA NIM at `c356fc7`](evidence/2026-12-22/nvidia-nim-c356fc7-local.json).** Repositories answer NVIDIA's
  documented model download listing. Seven journeys passed plain and under
  race with curl and a controlled NGC. No NIM container has run, because it
  needs an NVIDIA account and licence.
- **[ML repositories at `51b358b`](evidence/2026-12-22/ml-repositories-51b358b-local.json).** Stock FrogML 3.0.9
  publishes and loads models and datasets through hosted, group, proxy and
  replica repositories. Six journeys passed plain and under race on macOS.
  Linux CI and a JFrog Artifactory origin remain open.
- **[macOS Swift fixture at `51b358b`](evidence/2026-12-22/swift-fixture-51b358b-local.json).** Every SwiftPM step passes
  with 6.1.2 and 6.4. The Xcode steps cannot run on this Mac, so
  the [macOS workflow at `20c102d`](evidence/2026-12-23/ci-20c102d-macos-swift-pass.json) ran them. It also exposed and
  then confirmed the repair of DEFECT.0254: macOS 15 could not read our
  release dates, so SwiftPM there installed nothing.
- **[Agent Plugins proxy at `35dd120`](evidence/2026-12-22/agent-plugins-proxy-35dd120-local.json).** A proxy mirrors another
  installation's digest-pinned marketplace under local review. Stock JF CLI
  downloaded the listing and exact ZIP before and after decisions. Public
  marketplaces, signed installation and mixed groups remain open.
- **[Hex journeys at `7fda361`](evidence/2026-12-22/hex-journeys-7fda361-local.json).** Stock mix now covers restart,
  outage, group denial, two installations, revocation, tenants and
  retention, and the console template works as copied. They exposed
  DEFECT.0247: a Hex proxy ignored an origin's `must-revalidate`.
- **Linux CI at `41084e1`** [ended with](evidence/2026-12-22/ci-41084e1-linux-first-failures.json) the same four
  fixture failures on both architectures and a rate-limited Maven download
  on amd64. No product defect. The [repairs](evidence/2026-12-22/ci-repairs-3fafef5-local.json) passed locally.
- **Selectors for [OCI images](evidence/2026-12-24/oci-selectors-local.json) and [PyPI projects](evidence/2026-12-24/pypi-selectors-local.json).** A selector now also
  grants part of a restricted container registry (ADR 0242) or Python
  repository (ADR 0243), to read or to write. Passed locally with stock ORAS,
  pip and twine; Linux remains.
- **[DEFECT.0260](evidence/2026-12-24/foundation-restart-local.json).** While its registry was down, a proxy served
  each cached container image only once. Repaired. New journeys found it:
  stock Maven and ORAS now go through killed servers, cut transfers and a
  dead origin, as npm and PyPI already did. Passed locally; native Linux CI
  remains.
- **[Operating metrics](evidence/2026-12-24/operating-metrics-local.json).** Metrics now also cover cache answers,
  policy refusals, tenant shares, damaged storage and unfinished recovery
  (ADR 0241), so every signal of GOAL section 16 has one. Migration 23
  changed, and all upgrades to it passed again. Passed locally; native Linux
  CI remains.
- **[Download records](evidence/2026-12-23/download-records-local.json).** cratectl records who downloaded which
  exact bytes on which day (ADR 0240, schema 23). Retention can keep versions
  that are still downloaded, and Hugging Face listings count downloads. A
  stopping server now lets running downloads finish (DEFECT.0259). Passed
  locally; native Linux CI remains.
- **[Tenant shares](evidence/2026-12-23/tenant-fairness-local.json).** A busy tenant can no longer take every
  request or fetch slot of a server (ADR 0239). Workers take one job per
  tenant in turn. Passed locally; Linux and the mixed load profile remain.
- **[DEFECT.0258](evidence/2026-12-23/grant-concurrency-local.json).** A repository owner removed while its own
  request was under way could still give itself write access or lift
  required review. Repaired and passed locally; Linux remains.
  REPO.OWNERSHIP returns to implementing until a campaign includes it.
- **[DEFECT.0256](evidence/2026-12-23/remembered-absence-local.json).** A file its origin had removed could be
  served again when a client demanded a recheck during an outage. Every
  earlier candidate has this. Repaired and passed locally; Linux remains.
  The campaign at `a3cf2c18` failed on one test fixture (DEFECT.0257).
- **[Source rules](evidence/2026-12-23/source-rules-local.json).** Remembered 404s, stale windows, member order
  and reserved names held through an outage and two daemon kills. Passed
  locally with stock curl; Linux remains.
- **[Tenant isolation](evidence/2026-12-23/tenant-isolation-every-table-local.json).** The runtime login attacked another
  tenant's rows in all 99 tables and at every schema version since the
  second, and reached none. Passed locally; Linux remains.
- **[Sign-in sessions](evidence/2026-12-23/sign-in-session-revocation-local.json).** An administrator can end the sessions
  that OIDC, SAML or a passkey opened with one call (ADR 0238). Withdrawing
  trust stops new sessions only. Passed locally with stock providers, a
  Chromium passkey, a restarted daemon and the console; Linux remains.
- **npm selectors.** An owner can grant one scope or package of a
  restricted npm repository (ADR 0236). Stock npm passed on macOS and Linux arm64.
- **CI at `41084e1`** passed 20 of 22 workflows on the first attempt,
  among them the new editor clients on both architectures; the main
  workflow was still running at this entry. It cannot become an accepted
  campaign: GitHub never assigned a runner to the macOS job, and the
  [dispatched run](evidence/2026-12-22/ci-41084e1-macos-swift.json) failed in the Swift fixture (DEFECT.0248).
- **The campaign at `7f7b1b9` is accepted on GitHub too.** The hosted
  verifier passed [its nine runs](evidence/2026-12-22/github-7f7b1b9-exact-accepted.json)
  (run 50972102072), including a scheduled upgrade qualification that ran
  there since. It agrees with the earlier local acceptance on all 28 jobs
  that one covered, and all 30 job logs match independent copies.
- **The 95 commits after `9a26973` were checked before publication**, and
  [four gates failed first](evidence/2026-12-22/batch-gates-1a4444dd-first-failures.json).
  - The complete console suite failed (DEFECT.0243): gallery workflows that
    passed alone filled the tenant whose blank state another one checks.
    They now have their own tenant, and [all 27 browser tests with 211
    checks pass](evidence/2026-12-22/console-0c5b804165.json).
  - An npm replication journey published to the wrong installation on Linux
    (DEFECT.0244), because npm never resolves `localhost` to `::1` on a host
    without routable IPv6.
  - No workflow ran the VSCodium, IntelliJ, vsce and JFrog CLI journeys, and
    the campaign verifier refused any candidate that carried them
    (DEFECT.0245). `.github/workflows/editor-clients.yml` now runs them on
    Linux amd64 and arm64, and the verifier requires each by name.
  - A unit guard did not know that VSIX catalogs are never served stale
    (DEFECT.0246).
- **[Linux arm64 replay at `7d87949`](evidence/2026-12-22/linux-replay-7d87949-local.json).**
  139 journeys passed in an Ubuntu 24.04 container, among them all 14 editor
  and agent plugin journeys, which had only run on macOS. 16 more stopped at
  a client the container does not have and await Linux CI.
- **Hex is committed scope.** Earlier entries call its seven rows
  owner-gated. No owner decision says so, and GOAL.md section 6 names the
  format, so they are open work like any other. The one recorded question,
  anonymous reads of Hex.pm's key lists (ADR 0145), affects only clients
  that do not pin a public key.
- [Agent Plugins at `0dec84e9`](evidence/2026-12-22/agent-plugins-0dec84e9-local.json)
  passed 17 focused server cases and 134 unit cases per mode. JF CLI
  2.121.0 published and downloaded exact ZIPs. Group and replica reads
  reflected policy changes. Native CI installation refused missing
  evidence. [DEFECT.0242](evidence/2026-12-22/agent-plugins-first-observations.json)
  records a corrected lookup response order. [Chromium](evidence/2026-12-22/console-60a7ba37cb.json)
  passed five axe states. The [operator guide](docs/operator/agent-plugins.md)
  covers private hosted and group access. Proxying, successful signed
  installation and updates remain open.

- [Private VSIX proxy at `438c3e04`](evidence/2026-12-22/vsix-proxy-438c3e04-local.json)
  passed 32 integration cases per mode. VSCodium installed and updated
  reviewed snippets through a private proxy. Six concurrent readers
  checked manifests and archives. [DEFECT.0241](evidence/2026-12-22/vsix-proxy-first-observations.json)
  covered a refresh interrupting another download.
  [Chromium](evidence/2026-12-22/console-17f003f56e.json) passed seven axe
  checks. Only private catalogs with pinned URLs qualified locally.
  Public sources and groups with proxy members remain open.

- [Private VSIX galleries at `248e9b5c`](evidence/2026-12-22/vsix-248e9b5c-local.json)
  passed 23 integration and 131 unit cases in each mode. VSCodium installed
  an extension and its dependency, updated both through a group, installed
  from a replica and recovered from a truncated archive.
  [DEFECT.0240](evidence/2026-12-22/vsix-first-observations.json) affected
  the editor's download query. [Chromium at `467e3adf`](evidence/2026-12-21/console-ae0dca6f96.json)
  passed five axe checks. The [operator guide](docs/operator/vscode.md)
  describes the gateway. Microsoft VS Code, Cursor,
  Kiro, Devin and the full campaign remain open.

## 2026-12-21 progress

- [JetBrains recovery at `107bcf54`](evidence/2026-12-21/jetbrains-recovery-107bcf54-local.json)
  passed 12 cases in both modes. IntelliJ recovered from a truncated
  hosted ZIP in the original profile. Six HTTP readers shared one
  replacement download after daemon loss. Readers can receive a
  one-second retry instruction. Revocation stopped cached access.

- [Private JetBrains proxy at `72ef6666`](evidence/2026-12-21/jetbrains-proxy-72ef6666-local.json)
  passed 19 cases per mode. IntelliJ Community installed the two requested
  plugins through the proxy. Tests covered replacement during transfer,
  source outages, interrupted upstream downloads and policy changes.
  [Chromium](evidence/2026-12-21/console-2d327248d5.json) passed seven axe
  checks. Only pinned custom feeds are supported. Interactive updates
  and mixed groups remain open.

- [Private JetBrains galleries at `9f547f4c`](evidence/2026-12-21/jetbrains-9f547f4c-local.json)
  passed 15 cases in each mode, including three IntelliJ Community
  installs. [DEFECT.0239](evidence/2026-12-21/jetbrains-first-observations.json)
  required a filename for the standalone JAR. Name both plugin IDs
  [on the command line](docs/operator/jetbrains.md). Automatic dependency
  installation did not work. [Chromium on `bbc3712a`](evidence/2026-12-21/console-6172ea6e15.json)
  passed creation and review with five axe checks. The native campaign
  remains open.

- [Composer discovery at `b061974d`](evidence/2026-12-21/composer-discovery-b061974d-local.json)
  passed ten integration cases in each mode. After
  [the initial 404s](evidence/2026-12-21/composer-discovery-first-observations.json),
  Composer 2.11.4 found and installed the hosted library and cached
  application through one group. Tenant, grant, policy, freshness,
  precedence and budget checks passed locally. The public Packagist
  case and native Linux campaign remain open.

- [Owner decisions for five package families](docs/adr/0233-private-galleries-and-package-formats.md)
  allow implementation to proceed on all 35 operations. For private VS Code
  and JetBrains clients that omit credentials, use an authenticated gateway
  with scoped cratectl readers. Agent Plugins use marketplace JSON and
  ZIPs, NVIDIA NIM uses an NGC proxy and ML repositories use a
  FrogML-compatible API. Real NGC qualification still needs provider access.
- [Cancellation at `2ecb1329`](evidence/2026-12-21/reclaim-cancellation-2ecb1329-local.json)
  passed 21 server tests and seven job tests in ordinary and race
  modes. Build, lint, unit and race targets passed. After
  [the initial failures](evidence/2026-12-21/reclaim-cancellation-first-failure.json),
  cancellation now finishes a committed deletion across worker loss,
  release, retry and exhausted attempts. Later files survived.
  Native Linux and managed storage replay remain open.

- [Bucket outage at `8699d479`](evidence/2026-12-21/reclaim-bucket-outage-8699d479-local.json)
  passed 17 server and seven store tests in both modes. After
  [the initial failure](evidence/2026-12-21/reclaim-bucket-outage-first-failure.json),
  the worker now records a retry when the local copy is gone and
  the bucket is unavailable. A new worker completed deletion on
  Versity. Both Linux architectures and managed storage remain open.

- [Readiness at `1365eee0`](evidence/2026-12-21/readiness-1365eee0-local.json)
  records the exact build and separate assisted, ordinary operator and
  enterprise verdicts. All three remain unqualified. The temporary
  checkout and its 4.2 GiB of build and test files were removed.
- [Worker loss at `1365eee0`](evidence/2026-12-21/go-collection-worker-loss-1365eee0-local.json)
  passed seven scoped tests in ordinary and race modes. After the worker
  died between physical deletion and result commit, its replacement
  reconciled one object and removed two more. Released Go archives and
  the export manifest remained intact locally and on Versity. Integration
  vet passed. Security and packaging both returned exit code 2.
- [Service credential recovery at `d7a003e4`](evidence/2026-12-21/service-credential-recovery-d7a003e4-local.json)
  passed two focused tests in both modes. A discarded rotation response
  was reconciled by public ID across restart. The operator revoked the
  unclaimed replacement and switched to a tested private configuration.
  A second restart preserved revocation and access for the new reader.
  Build, lint, unit and race targets passed. Linux replay remains open.
- [Batched purge at `c508c2c2`](evidence/2026-12-21/go-purge-batch-c508c2c2-local.json)
  passed ten server tests and one store test in each mode. From 1,024 Go
  versions, the first purge selected 999 paths beyond 1,840 protected
  paths. Retry preserved the last three for the next approval. The first
  ordinary apply took 153 ms on local PostgreSQL. A stale path, digest
  or revision rolled the entire batch back. Larger mixed loads and
  native Linux replay remain open.
- [CRAN group ownership at `0949ba08`](evidence/2026-12-21/cran-group-0949ba08-local.json)
  passed 11 scoped tests in each mode. Stock R fetched a mixed graph
  through the group before and after restart. Source, macOS and Windows
  archives share one hosted owner. A hosted publication invalidates an
  earlier mirror selection. [The architecture fix at `c78cf997`](evidence/2026-12-21/architecture-checks-c78cf997-local.json)
  passed build, lint, unit and race checks. The [initial findings](evidence/2026-12-21/cran-group-first-observations.json)
  are retained. Linux and native Windows replay remain open.
- [Conda and CRAN lifecycle at `83afd86d`](evidence/2026-12-21/conda-cran-lifecycle-83afd86d-local.json)
  passed 27 focused integration tests in each of ordinary and race mode
  on macOS arm64. Stock R and micromamba checked retirement, restore
  across restart, scheduled retirement, permanent purge and physical
  collection. The two-installation tests now share port 38443 on IPv4
  and IPv6. The [earlier fixture runs](evidence/2026-12-21/replication-loopback-first-observations.json)
  are excluded. Native Linux replay remains open.
- [Conda and CRAN authorization at `7f7b1b9`](evidence/2026-12-21/conda-cran-authorization-7f7b1b9-review.json)
  passed review against the accepted Linux campaign. Both architectures
  exercised reader restrictions, grant and credential revocation,
  same-name tenant isolation, policy denial and recovery. The main
  workflow used micromamba 2.9.0 and R 4.3.3. The separate Conda and
  CRAN workflows were unselected and contributed no passes.
- [Readiness at `aa4cd674`](evidence/2026-12-21/readiness-aa4cd674-local.json)
  remains unqualified for assisted use, ordinary installation and
  enterprise release. Build, lint, console reproduction, unit and race
  checks passed. Security and packaging returned 2. Full integration
  and conformance remain open. Temporary databases, the checkout and
  its build cache are gone.
- [Release retention at `8aab783b`](evidence/2026-12-21/go-release-retention-8aab783b-local.json)
  passed three focused tests in ordinary and race runs. A replacement
  worker using a fresh database pool completed an existing inventory
  job. Both storage locations kept the three release files and the
  export manifest. Recovery after abrupt process loss during physical
  removal and large inventory measurements remain open.
- [Scheduled collection at `aa4cd674`](evidence/2026-12-21/go-collection-aa4cd674-local.json)
  passed 11 cases each in ordinary and race runs. The worker stopped a
  Go schedule too small to purge one version. It selected eligible
  paths behind recent retirements. In a local Versity Gateway bucket,
  a scheduled run retained the files of an open export. After worker
  expiry, the next run removed the three unshared files from disk and
  the bucket and retained the manifest. Tests aged fixture timestamps.
  Linux and production provider coverage remain open.
- [Console at `be60b36b`](evidence/2026-12-21/go-live-console-be60b36b-local.json)
  passed all 24 Chromium tests and 201 assertions. The retired Go
  journey used the live registry and PostgreSQL. It verified the
  administrator preview, tenant isolation, policy changes during
  collection, cancellation and the retained receipt.
- [Readiness at `25c78191`](evidence/2026-12-21/readiness-25c78191-local.json)
  remains unqualified for assisted use, ordinary installation and
  enterprise release. Build, lint, console reproduction, unit and race
  checks passed. Security and packaging returned 2. Full integration
  and conformance remain outstanding.
- [Go lifecycle at `25c78191`](evidence/2026-12-21/go-lifecycle-25c78191-local.json)
  passed 28 local cases in ordinary and race runs. The purge planner kept
  each version together. Collection retained shared bytes and active
  export pins. Stock Go downloaded the original archive after source
  shutdown from a signed historical export. Chromium checked the built
  console using simulated management responses. The temporary checkout
  and caches are gone. See the later live console and scheduled bucket
  replays above. Linux replay remains open.
- [Credential review at `7f7b1b9`](evidence/2026-12-21/credentials-7f7b1b9-review.json)
  verifies rotation of cratectl service credentials. The accepted Linux
  campaign covered both architectures and the prior schema upgrades.
  Revocation of existing sign-in sessions across changes in trust and
  recovery from interrupted service-token rotation remain open.

- [Readiness at `a1973282`](evidence/2026-12-21/readiness-a1973282-local.json)
  remains unqualified for assisted use, ordinary installation and
  enterprise release. The build, lint, unit and race checks passed.
  Security and packaging returned 2. Full integration and conformance
  have yet to run on this series. Review with `git log 9a26973d..main`.
  The temporary checkout, build cache and containers are gone.
- [NuGet and content permissions at `a1973282`](evidence/2026-12-21/nuget-access-a1973282-local.json)
  passed 16 local cases in both ordinary and race runs. After a daemon
  restart with an unavailable origin, fresh dotnet clients listed both
  previously described versions without downloading either archive.
  NuGet checks included PowerShell installation, cache expiry, reapproval
  and a group change during a refresh. Stock curl checked generic group
  selectors across revocation, digest denial, owner change and restart.
  The [initial replay](evidence/2026-12-21/nuget-8c7e907d-local.json)
  records DEFECT.0228 and the subsequent unit failure. At `79e56abf`
  the proxy began retaining both cache windows while admitting only fresh
  metadata. Replay the expanded tests on native Linux amd64 and arm64.
  Windows NuGet clients, symbols and DEFECT.0149 remain open.
- [Readiness at `e89c5c82`](evidence/2026-12-21/readiness-e89c5c82-local.json)
  remains unqualified for assisted use, ordinary installation and
  enterprise release. Build, lint, unit and race checks passed. Security
  and packaging both returned exit code 2. Review this local series with
  `git log 9a26973d..main`. No new Linux campaign has run on this series.
- [SAML at `e89c5c82`](evidence/2026-12-21/saml-e89c5c82-local.json)
  passed with stock Keycloak 26.8.3 and SimpleSAMLphp 2.5.6 on macOS
  arm64. Before and after restarting the daemon, Chromium saw both
  expected roles and both expected tenant refusals for each provider.
  One tenant required encrypted assertions. The test covered fresh
  sign-ins, leaving in-flight and multi-host recovery open. Repeat the
  two new cases in both native Linux phases.
- [Conan at `d89993c7`](evidence/2026-12-21/conan-d89993c7-local.json)
  passed ordinary and race tests on macOS arm64 with PostgreSQL 16.15.
  A restarted proxy served a complete cached revision during HTTP 503,
  including during the retry window after DEFECT.0227 was fixed. A
  second tenant deployed both group owners' packages and followed
  policy withdrawal, deletion and recovery. Ansible group replication
  also passed. Repeat the new journeys on both Linux architectures.
- [SwiftPM at `35b3b54d`](evidence/2026-12-21/swift-35b3b54d-local.json)
  passed the four selected registry pin checks in ordinary and race runs.
  Fresh clients resolved the group before and after a daemon restart.
  Xcode 27.1 could not load CoreSimulator on this host. Its two local
  attempts failed before registry access. The macOS workflow now checks
  SwiftPM and Xcode separately. The Linux workflow requires Swift 6.4.3
  and its native target. Both workflow changes await an authorized run.
- [NuGet review at `7f7b1b9`](docs/qualification/verification-review.json)
  confirmed PowerShell installation, proxy and group registration, search,
  policy and tenant checks in both Linux phases. Hosted, proxy, group and
  authorization remain in progress. Native Windows client coverage,
  symbol and metadata support, and the macOS registration difference in
  DEFECT.0149 remain open where applicable.
- The [client records](docs/qualification/parity.json) now include
  versions for 58 previously empty entries at `72209eb`. Six secondary
  client versions across four operations were absent from the original
  reports. They are identified in
  [remaining work](docs/qualification/remaining.json) for a fresh run.
- Capability and journey records now agree on state, candidate and
  evidence for all 450 operations. The reconciliation restored missing
  links in 24 journeys and used local replay evidence for three
  outdated planned states. All three remain in progress. The lint
  checks compare the ledgers, unfinished list and review decisions.
- [The fourth review at `7f7b1b9`](docs/qualification/verification-review.json)
  verified SCIM account provisioning, Pub groups and NuGet replication.
  The macOS NuGet registration issue in DEFECT.0149 remains open.
  The review kept Conan proxy restart, Conan group replication, Swift
  group qualification and SAML tenant isolation and restart checks open.
- [MCP integration at `93c418a2`](evidence/2026-12-21/mcp-integration-93c418a-local.json)
  repeated all 28 checks against a generic artifact in ordinary and
  race builds, including two daemon restarts. Both Linux integration
  inventories now require the test. The first lint run flagged the
  new external process in the integration test. Registering that test
  resolved the failure. Lint, unit, race and MCP checks passed locally.
- [MCP at `a940de8c`](evidence/2026-12-21/mcp-a940de8c-local.json)
  passed 28 SDK checks and 25 repository checks on macOS arm64. A
  [prior run](evidence/2026-12-21/mcp-051d5b07-local.json) confirmed
  the repair for DEFECT.0226. The adapter now accepts the expanded
  format list. Operators with write access can inspect a digest's
  lifecycle through a sixth read-only tool. Stock npm refused the
  deleted archive and recovered identical bytes after restoration.
  Both runs removed their disposable databases. Lint, unit, race and
  MCP race checks passed. Native Linux replay remains open.
- [Frozen installs at `0f3b0dd`](evidence/2026-12-21/locked-clients-0f3b0dd-local.json)
  passed on macOS arm64 with and without the race detector. pnpm, Yarn,
  uv and Poetry reused unchanged lockfiles after policy approval. pnpm
  and uv also exercised group grant removal, restoration, revocation
  and proxy outages. Both proxies refused stale responses when the
  upstream required revalidation. Linux replay of the new cases is open.
- [Chromium at `df92866`](evidence/2026-12-21/console-4ea9314aac.json)
  passed 23 tests and 196 checks with no skips or flaky results. The
  [scheduled retention run](evidence/2026-12-21/console-126721e30c.json)
  passed independently. The focused driver had listed a stale count of
  19 tests. It now checks its expected count and focused selections
  against the suite. These fixtures use loopback HTTP. The full report
  identifies the journal and checksum responses supplied by test fixtures.
- [Go replica export at `689a2ef`](evidence/2026-12-21/go-replica-export-689a2ef-local.json)
  now records the route observed by the replica. The CLI checked a
  separately signed journal, refused a changed source and preserved the
  original manifest. Stock Go downloaded the exact ZIP offline. A mixed
  route blocked preview until another pass reconciled the files. Source
  withdrawal blocked a previously opened export. Twelve server and 23
  store cases passed locally in both modes. Two additional offline graph
  tests failed their native Linux prerequisite on macOS. Both remain
  required. Lint, unit and race targets passed.
- [The third review at `7f7b1b9`](docs/qualification/verification-review.json)
  verified Chef proxy, replication, search, authorization and lifecycle.
  Knife publication remains open. Eight other decisions cover scanner
  isolation, SPDX, CycloneDX, VEX, vulnerability policy, waivers, rescans
  and offline advisory data. The stock-analyzer step passed twice on
  each Linux architecture. The isolation review covers the tested file
  and TCP restrictions. UDP isolation and broader security qualification
  remain open.
- [Bower and p2 reader publication checks at `ed893fd`](evidence/2026-12-21/reader-publication-ed893fd-local.json)
  passed on macOS arm64 with real PostgreSQL, normally and under the
  race detector. A reader's first upload returned 403. The owner found
  no file, then published the same bytes. Stock Bower and Tycho consumed
  the packages. Lint, unit tests and race tests passed on that checkout.
  The new checks still need a whole accepted campaign.
- [A second review at `7f7b1b9`](docs/qualification/verification-review.json)
  verified ten more operations. Signed release bundles, resumption,
  integrity, acknowledgments, rate limits, rollout and withdrawal passed
  between separate installations on one host. The source blocked a bundle
  after a file was denied. The review also covered external CI identity
  exchange, Notation verification and running the core without an
  entitlement service through an offline upgrade and restore. The live
  GitHub identity exchange passed once in its own workflow.
- [CocoaPods retention and exact search at `b859804`](evidence/2026-12-21/cocoapods-retention-b859804-local.json)
  passed seven local server journeys on macOS arm64 normally and under
  the race detector. Only published versions count toward keep-one.
  Stock CocoaPods installed the newer version and its dependency, failed
  on the retired version and installed it after an exact-byte restore.
  Exact search found hosted and cached proxy podspecs. The
  [Chromium retention run](evidence/2026-12-21/console-010e893a7d.json)
  used OCI fixtures. These additions await an accepted campaign.
- [The review at `7f7b1b9`](docs/qualification/verification-review.json)
  verified 54 more operations. These cover 16 group, 13 hosted, 11
  lifecycle, six proxy, four authorization, two search and two replication
  rows. Each decision lists the server tests that ran, including the six
  CocoaPods tests that also ran with Xcode. Three reviewed rows stayed
  open. CocoaPods demonstrated manual retirement and restore but lacked
  policy-driven retention. The p2 and Bower tests showed credential
  revocation but lacked an explicit reader publication refusal.
- [The campaign at `7f7b1b9`](evidence/2026-12-21/github-7f7b1b9-exact-local-accepted.json)
  passed the candidate's verifier and the stricter local verifier at
  `3249bce`. All 28 independently downloaded logs matched in length and
  SHA-256. Six push workflows and two existing manual runs covered the
  main suite, Go, JVM, OCI, upgrades, export portability, macOS CocoaPods
  and live GitHub identity exchange. The other 21 workflows did not run.
- [Named results](evidence/2026-12-21/linux-ci-7f7b1b9-integration.json)
  include 1,039 cases on amd64 and 1,030 on arm64, each once normally and
  once under the race detector. Counts include unit tests and fuzz seeds
  in the four integration packages. Four Nexus and five Vagrant journeys
  ran only on amd64. Both Linux jobs passed the RubyGems and Ansible cases
  from DEFECT.0222 and DEFECT.0223. The stock analyzers ran twice on each
  Linux architecture. The macOS analyzer steps were skipped.
- [DEFECT.0224](evidence/2026-12-21/campaign-test-inventory-3249bce.json)
  showed that passing package summaries could hide a missing test. For
  candidates with per-test output, the verifier now checks every name
  against its package and phase. It also checks architecture exclusions
  and requires both Linux analyzer results. All 66 campaign tests passed.

## 2026-12-20 progress

148 capabilities are verified, the ledger's first: 261 are implementing,
38 planned and 3 implemented.

- **The first verification review** (`docs/qualification/verification-review.md`).
  A row is verified only against a whole campaign that the exact-source
  verifier accepted at one candidate, and only when every item its own
  limits name as remaining has later evidence, its journeys show exact
  bytes, permissions and tenant isolation, a policy denial and recovery,
  every journey behind it passed in the campaign on Linux amd64 and arm64,
  plainly and under the race detector, and no open defect affects it. The
  review checked the 35 format replication rows that awaited such a
  campaign against `72209eb`. 29 are verified there: OCI, Maven, npm, PyPI,
  Cargo, APT, RPM, APK, opkg, Helm, Conan, Composer, RubyGems, Conda,
  Swift, Pub, Terraform, Ansible, Vagrant (on amd64, as its workflow
  declares), p2, Bower, Bazel, Git LFS, Hugging Face, generic, LuaRocks,
  Nix, VCS and Skills replication, each with its stock clients' versions.
  Six are not, and their next actions name what they lack: Go (offline
  export provenance for replicated modules), CocoaPods (trunk-style
  publication, and its macOS workflow was not in the campaign), Chef and
  Puppet (a two-installation journey) and CRAN (DEFECT.0195 is open); Hex
  stays owner-gated. Each decision and its reasons are in
  `docs/qualification/verification-review.json`.
- **21 format search rows are verified at `72209eb`**: Go, APT, RPM, APK,
  opkg, Helm, Conan, RubyGems, Swift, Pub, Terraform, Ansible, Vagrant, p2,
  Bower, Bazel, Git LFS, LuaRocks, Nix, VCS and Skills. Search reads the
  durable artifact rows under current grants and policy in one transaction,
  so it has no index to lose, and recovery does not apply to it as a
  separate case. Grants, denial and tenant isolation come from each row's
  journeys and, where a format is found through the shared tenant search,
  from that search's own journey, which shows restricted repositories only
  with a grant, hidden denied, unreviewed and retired artifacts, and nothing
  for another tenant; the review criteria now say so. CocoaPods, Chef
  (Supermarket search endpoints), Puppet (Forge v3 module search) and
  Hugging Face (gating and download counts) name what they lack, and Hex
  stays owner-gated.
- **18 format authorization rows are verified at `72209eb`**: APT, RPM,
  APK, opkg, Helm, Conan, Composer, RubyGems, Swift, Pub, Terraform,
  Ansible, Vagrant, Git LFS, Hugging Face, LuaRocks, Nix and Skills. With
  its stock client each refuses anonymous or invalid credentials and a
  reader's publication, stops a revoked credential, and gives another
  tenant's identical coordinates nothing. Chef, Puppet and Bazel still need
  a revoked credential shown to stop their clients, and p2, Bower and VCS
  need that and another tenant's refusal, as the other formats show each
  per format; CocoaPods and Hex are as before.
- **10 format lifecycle rows are verified at `72209eb`**: Helm, Conan,
  RubyGems, Swift, Pub, Terraform, Ansible, Hugging Face, LuaRocks and
  Skills. With each stock client a denied version is withdrawn, a retired
  one stops resolving until restored, and a keep-one retention policy
  leaves only the versions it keeps. Bower's lifecycle row was first
  marked verified and then corrected back: no Bower journey shows a denied
  version withdrawn from bower's version listing, and neither does VCS's
  for git, so both now name it. APT, RPM, APK, opkg, Nix, p2 and
  Vagrant show denial, retirement and restore but no retention policy,
  which the other formats show per format, so they now name it; Chef,
  Puppet and Bazel still need retention policies, and Go needs safe
  collection and offline export of retired versions.
- **6 format hosted rows are verified at `72209eb`**: Conan, RubyGems,
  Pub, Ansible, Skills and Helm, each with a journey in which an
  interrupted publication leaves nothing listed and a restarted daemon
  serves the exact bytes. Helm was first named as lacking that journey;
  its stock-helm process journey already kills the daemon and interrupts
  an upload, so the review corrected it. RPM, APK, opkg, Vagrant, p2,
  Bower, Nix and VCS have no such journey, which the other formats show
  per format, and now name it. Swift (Xcode), Terraform (provider proxies and network mirrors),
  Puppet (Forge search), Bazel (patches and console setup), Git LFS (SSH
  and other transfer adapters), Hugging Face (Xet and pull requests) and
  LuaRocks (rock signatures) name what remains.
- **14 format proxy rows are verified at `72209eb`**: APT, RPM, APK, opkg,
  Helm, Pub, Ansible, Puppet, Vagrant, Bower, Bazel, Hugging Face, Nix and
  VCS. With each stock client the proxy serves the upstream's exact bytes,
  withholds a denied or unreviewed version, and serves its cache through
  an upstream outage within its stale window. Chef, p2 and Skills show no
  such outage journey and now name it; Conan (proxy replication), Swift
  (Xcode), Terraform (VCS module locations), LuaRocks (signature files) and
  CocoaPods (git-source caching) name what remains.
- **5 format group rows are verified at `72209eb`**: Helm, Chef, Puppet,
  Bazel and Hugging Face, where a denial at the owning member fails closed
  through the group instead of falling through to another member's copy.
  APT, RPM, APK, opkg, Nix, Vagrant, p2, Bower, VCS and Skills groups show
  installs and refused publication, but no denial through the group with
  another member holding the same package, so they now name it. Conan,
  Terraform and LuaRocks groups still need a daemon restart through the
  group, and RubyGems group search.
- **13 release rows are verified at `72209eb`**: immutable manifests,
  stages, approvals, separation of duties, promotion, rollback, monitoring
  and evidence export, where releases keep their exact bytes through
  promotion with each format's stock client, a creator cannot approve their
  own release, evidence gates hold promotion until the required assessment
  and build exist, and stages roll back; and cosign, in-toto, SLSA, private
  trust and offline verification, where a signature policy refuses
  unsigned, rogue-key and unattested images directly and through groups.
  Build information and dependency graphs still need native CI plugins, CI
  identities JWKS discovery and a campaign that runs the live exchange, and
  Notation RFC 3161 timestamps.
- **4 security rows are verified at `72209eb`**: package-native signatures
  and provenance (stock npm, pip and Maven consume only content whose
  signature or provenance verifies against configured trust), maturity
  holds released by the worker's scheduled re-evaluation, and reverse
  impact from advisories through builds and releases to deployments.
  Vulnerabilities, VEX, waivers, rescans, licenses and offline intelligence
  wait on the scanner sandbox's stock-analyzer test running on Linux CI;
  the SBOM rows also need SPDX 3.0; malicious content and secrets need
  full feeds and broader detectors.
- **20 more rows are verified at `72209eb`**: repository templates,
  properties, labels, ownership and archive; LDAP sign-in, emergency
  access and provider exceptions; edge distribution; projections; quotas,
  encryption at rest, customer keys and collection safety; pull and push
  replication, federation conflicts, loop protection and OpenTelemetry
  export; and Harbor migration. Each row's note says which cases apply:
  policy denial does not apply to projections, encryption or key custody,
  nor permission cases to telemetry. Selectors (selected index access),
  repository collection (retention-driven deletion, scheduling and object
  stores), SAML (other providers), SCIM (an identity-provider product's
  client), seven distribution rows (destination-side withdrawal and more
  formats), and the Nexus, Pulp and generic migration rows (more formats,
  permission translation and other Pulp content types) name what remains.
  Every row that awaited a whole campaign is now reviewed except the seven
  Hex rows, which stay owner-gated.
- **Group owners keep withheld content** (`c836bd8`, ADR 0203,
  DEFECT.0211). The review's group-denial gaps turned out to be a defect.
  - **What was wrong.** Several groups chose an owner from consumable
    content, so a denial at the member holding a package released it to a
    lower member's copy:
    - APT, RPM, APK and opkg indexes and Vagrant catalogs listed the lower
      member's copy. Downloads still failed at the first holder.
    - Nix served the path from the next member.
    - Bower and VCS groups passed the name on.
    - Skills groups asked a proxy member, and a direct download of a
      version the hosted owner lacked reached the proxy's copy.
  - **The fix.** The first member holding a name or path now owns it,
    whatever its state, as ADR 0094 already required for Pub.
  - **Evidence.** The new stock-client journeys failed at exactly those
    checks against the parent `8ac7334` and pass at `c836bd8`
    (`evidence/2026-12-20/group-owner-c836bd8-local.json`).
  - **Other gaps closed in the same journeys:**
    - git and bower now show a denied version withdrawn, a revoked
      credential stopped, and another tenant's same-named repository
      empty.
    - The Skills proxy serves its stale window offline, and reports its
      cache outcome, which it did not before.
    - New process journeys cut a VCS push and a Bower upload off midway,
      then restart the daemon. 16 rows now wait for a Linux replay.
  - **Also corrected.** The review had marked hosted Helm as lacking a
    restart journey. It does not lack one, so hosted Helm is verified,
    making 140 rows.
- **Retention for eight more formats and other journey gaps**
  (`7887e4a`, ADR 0204,
  `evidence/2026-12-20/gaps-7887e4a-local.json`).
  - **Retention.** APT, RPM, APK, opkg, Vagrant, Chef, Puppet and Bazel now
    have retention units. Each journey retires the older of two versions
    under a keep-one policy. The stock client then resolves only the kept
    version until the retired one is restored.
  - **Not covered.** Nix and p2 have no retention: a Nix closure names
    exact paths, and p2 clients publish their own indexes.
  - **Other gaps closed:**
    - A revoked credential now stops Berkshelf, puppet, Bazel and Tycho.
    - p2's other tenant finds nothing at the same repository name.
    - The Chef and p2 proxies serve their stale windows offline.
    - Conan, Terraform and LuaRocks groups serve the same bytes after a
      daemon restart.
    - Chef and Puppet replication runs across two installations.
  - 19 more rows now wait only for a Linux replay.
- **Release bundles honor current policy** (`ae091c4`, DEFECT.0212,
  ADR 0122 decision 8, `evidence/2026-12-20/dist-ae091c4-local.json`).
  - **What was wrong.** A bundle read release files straight from the
    object store by digest. A file denied, retired or held for review
    after the release was recorded was still exported.
  - **The fix.** Each bundle document and bundle request now re-checks
    every file and VCS closure object under current policy, as promotion
    does, in one query per release. The 1000-file release bundles as fast
    as before.
  - **New journey cases.** A reader cannot open, acknowledge or withdraw
    a distribution. Another tenant finds no release of the name. A denied
    file withholds the bundle (409) until the denial is lifted; against
    the parent, the bundle was served (200).
  - **Review corrected.** The review had marked the seven DIST rows as
    lacking "more formats" and "destination-side withdrawal". Both already
    had evidence: VCS tag bundles, and edge sync retiring an edge's copy.
    The rows actually lacked these refusal cases and were affected by
    this defect. They now wait for a Linux replay.
- **The scanner sandbox's stock analyzers run on Linux CI** (`292f96b`).
  - **What changed.** The Source and unit jobs on amd64 and arm64 fetch
    the nine analyzers, each pinned by its publisher's SHA-256, and install
    ESLint from its lockfile without scripts.
  - **What runs.** `TestScannerSandboxRunsStockAnalyzers`, plainly and
    under the race detector.
  - **Pre-check.** With the real arm64 artifacts the fetch script
    unpacked, the test passed in an Ubuntu 24.04 container under Landlock
    ABI 8.
- **8 migration rows are verified at `72209eb`**, correcting the review.
  - **Rows.** Nexus migration, inventory, dry run, incremental sync,
    checkpoints, cutover, rollback and inventory verification.
  - **What the review missed.** Their limits already recorded later
    evidence for the three items it called missing. The keyword matching
    missed "roles … were translated".
    - More formats: npm and PyPI at `95e8d65`, Docker at `3d8f698`.
    - Permission translation: source roles became read and write grants.
    - Scale measurements: 1000-asset runs.
  - **Campaign.** Every journey behind them passed at `72209eb` on amd64,
    plainly and under race. The real-Nexus journeys are declared not
    native to arm64.
  - **Still not verified.** Pulp migration still needs other content
    types.
- **Forge and Supermarket search** (`c8817e1`,
  `evidence/2026-12-20/search-c8817e1-local.json`).
  - **Puppet.** Hosted repositories answer the Forge v3 module search
    (`v3/modules?query=`, `v3/modules/OWNER-NAME`).
  - **Chef.** Hosted repositories answer the Supermarket's
    `api/v1/search?q=` and `api/v1/cookbooks/NAME`.
  - **Journeys.** The curl journeys find by name, owner and summary, find
    nothing of another tenant's, and lose a denied version. The pinned
    OpenVox has no search action, so curl is the stock client.
  - Puppet search and hosted and Chef search now wait for a Linux replay.
- **RubyGems groups are replication sources and searchable** (`4ad8383`,
  ADR 0202, `evidence/2026-12-20/rubygems-group-4ad8383-local.json`).
  - **Replication.** A group's feed lists each gem only from the member
    owning its name. The owner is decided by the archive's own spec, as
    the group's download decides. A replica served stock gem the owner's
    words until a denial at the owner withdrew them.
  - **Search.** Stock gem search through a group lists each name once, at
    its owner's version.
  - **Restart.** Already shown through the group by the RubyGems restart
    journey.
  - RubyGems groups now wait for a Linux replay.
- **npm repositories work with stock pnpm and Yarn** (`be3a9bf`, ADR 0205,
  DEFECT.0213, `evidence/2026-12-20/npm-clients-be3a9bf-local.json`).
  - **Defect.** GOAL section 6 requires pnpm and Yarn beside npm, and no
    journey ran them. Both gate fresh releases by default for a day using
    each version's publication time, and cratectl's packuments had none.
    Default Yarn 4.19 refused every version, even two days old, and
    pnpm 12's gate held nothing back.
  - **Repair.** Hosted, proxy and group packuments date each version:
    hosted by publication to the repository, proxy by the upstream's
    recorded time, group by the member that answers for it.
  - **Journey.** npm, pnpm and Yarn published; pnpm and Yarn installed
    with lockfiles, frozen reinstalls and a dist-tag, hosted, through a
    group and through a proxy in another tenant. A reader, a wrong token,
    another tenant and a denied version were refused.
  - The four npm rows it covers now wait for a Linux replay.
- **Linux CI passed at `3f8813e`** (run 50556449032,
  `evidence/2026-12-20/linux-ci-3f8813e-integration.json`).
  - Every integration test passed, plain and under the race detector:
    976 on amd64 and 968 on arm64. The 8 Vagrant and Nexus journeys run
    on amd64 only, since that software has no Linux arm64 build.
  - The stock-client conformance and Chromium console steps also passed
    on both architectures.
  - The Pub, Ansible and Swift group and group-replication journeys are
    among them, so those three group rows now await an accepted campaign.
    Swift is the runner image's 6.4.3, recorded rather than pinned.
- **PyPI repositories work with stock uv and Poetry** (`276c538`,
  ADR 0206, DEFECT.0214 and DEFECT.0215,
  `evidence/2026-12-20/pypi-clients-276c538-local.json`).
  - **Defects.** GOAL section 6 requires uv and Poetry beside pip and
    twine, and no journey ran them. Their builds of a project without a
    readme carry metadata of headers alone, which cratectl refused. The
    JSON index claimed PEP 700's version 1.1 without its `versions` key
    and dated no file, so uv's `--exclude-newer` found nothing and pip's
    `--uploaded-prior-to` refused the index.
  - **Repair.** Headers alone are complete metadata. Each JSON project
    page lists its versions and dates each file: hosted by upload, proxy
    by the upstream's recorded time, group by the answering member.
  - **Journey.** uv and Poetry built and published; uv's and pip's
    cutoffs, uv and Poetry locks and reinstalls ran hosted, through a
    group and through a proxy in another tenant. A reader, a wrong token,
    another tenant and a denied version were refused.
  - The four PyPI rows it covers now wait for a Linux replay.
- **NuGet works with stock PowerShell's PSResourceGet** (`daa528b`,
  `evidence/2026-12-20/nuget-powershell-daa528b-local.json`).
  - **Journey.** PowerShell 7.7.1 published, found and installed modules
    with their required modules over HTTPS. A reader's publication was
    refused with 403, and a wrong credential, another tenant and a denied
    version were refused too.
  - **Isolation.** .NET on macOS keeps PSResourceGet's repository store in
    the account's own Library whatever HOME says. Off Linux the journey
    therefore runs Linux PowerShell in the pinned Ubuntu image. An early
    local run wrote that store into this machine's Library; it was
    removed.
  - **Gap.** PSResourceGet resolves through a feed's registrations, which
    NuGet groups and proxies do not serve. The group and proxy rows now
    name that as their next step.
- **Hosted RPM, APK, opkg, Nix, Vagrant and p2 repositories survive restarts**
  (`dd03b7f`, `evidence/2026-12-20/hosted-restart-dd03b7f-local.json`).
  - **Journeys.** Each runs its stock client against a real cratectld
    process: dnf, apk with abuild-sign, opkg with usign, nix, Vagrant
    2.4.9, and Maven with Tycho.
  - **Interrupted upload.** An upload cut off midway published nothing.
    Nix and p2 refused the index that named the unfinished file.
  - **Restart.** After a full publication the daemon was killed and
    restarted. Each client then took the newest content, and the earlier
    version where the format pins one. The bytes were unchanged, and each
    format still refused a misplaced upload.
  - **Containers.** Clients reach the daemon as example.com. On Linux a
    bridge relay carries those connections to the loopback daemon.
  - The six hosted rows now wait for a Linux replay; Vagrant's runs on
    amd64 only.
- **CocoaPods trunk push** (`8ded5f5`, ADR 0207,
  `evidence/2026-12-20/cocoapods-trunk-8ded5f5-local.json`).
  - **Endpoint.** Stock `pod trunk push` publishes to a hosted repository's
    trunk endpoint. `TRUNK_SCHEME_AND_HOST` names the endpoint and
    `COCOAPODS_TRUNK_TOKEN` carries a cratectl writer token.
  - **Rules.** The podspec follows its archive, as with curl. The client
    lints by downloading that archive, so a writer may read back an
    unpublished archive, while readers see only published versions.
  - **Receipt.** The client reads it without credentials, so it is a
    sealed grant that re-checks the pusher's identity.
  - **Local limit.** This workstation's Xcode needs first-launch
    components, which would accept Xcode's licence, so the local lint
    skipped compilation. The macOS workflow lints with Xcode.
  - Six CocoaPods rows now await a campaign that runs the macOS CocoaPods
    workflow, which the campaign contract does not yet include.
- **p2 served indexes, retention and group owners** (`3ef5bb2`, ADR 0208,
  `evidence/2026-12-20/p2-groups-3ef5bb2-local.json`).
  - **Served indexes.** A hosted repository's indexes leave out retired,
    denied and unreviewed bundles, and each bundle id's versions are a
    retention package.
  - **Retention.** With stock Tycho, a keep-one policy retired the older
    version until it was restored.
  - **Groups.** A group names each hosted member through a view, in which
    the first member holding an id owns it. A denial at the owner failed a
    group build closed. At the parent it fell through to the other
    member's copy.
- **Linux CI at 155ef30** (run 50652291890, `evidence/2026-12-21/linux-ci-155ef30-integration.json`).
  Every integration test passed on amd64 and arm64, plainly and under the race detector, except the two RubyGems proxy journeys of DEFECT.0222; 118 rows record the replay, and DEFECT.0211 to 0221 are replayed on Linux.
- **DEFECT.0222 and DEFECT.0223: RubyGems and Ansible journeys failed on Linux CI** (repaired at `aaa6642` and `df04178`, `evidence/2026-12-21/`).
  Ubuntu's RubyGems 3.4 searches Marshal specs indexes, which RubyGems proxies now derive (ADR 0229); a default gem and a timing shortcut broke two journeys. 155ef30 cannot be accepted.
- **Offline upgrade and cold restore** (`c20e930`, `evidence/2026-12-20/offline-upgrade-c20e930-local.json`).
  With no network, the schema 21 release accepted at 9601b37 installs and publishes, the candidate migrates it to schema 22, and a cold physical backup restored to a second cluster serves both packages.
- **DEFECT.0221: the public Cargo fixture pinned one DNS lookup** (repaired at `52d3284`, `evidence/2026-12-20/ci-cargo-public-dns.json`).
  The amd64 job at c3a3c5b failed when cratectl's own lookup of crates.io's CDN drew an address outside the pinned list, so c3a3c5b cannot be accepted.
- **Git LFS groups fail over between remotes** (`473dde3`, ADR 0228, `evidence/2026-12-20/gitlfs-failover-52d3284-local.json`).
  With `git_lfs_failover`, a group passes over a proxy whose remote is down when that proxy would serve any verified object on arrival. A proxy of the Hugging Face Hub serves a public Git host's LFS objects.
- **Hosted Puppet, Bazel and CocoaPods repositories survive restarts** (`30dcbda`, `evidence/2026-12-20/hosted-restart-52d3284-local.json`).
- **DEFECT.0220: every CI run since 7887e4a failed the APK template journey** (repaired at `eede5de`, `evidence/2026-12-20/ci-apk-template-fixtures.json`).
  Candidates from 7887e4a to eede5de's parent cannot be accepted; the next campaign must be at eede5de or later.
- **CocoaPods trunk pushes followed through search, replication and retirement** (`6488b87`, `evidence/2026-12-20/cocoapods-trunk-6488b87-local.json`).
- **Pulp Hugging Face caches plan as proxies** (`f319be4`, ADR 0227, `evidence/2026-12-20/pulp-hf-f319be4-local.json`).
  Every content type of the evaluated Pulp image is now migrated or proxied.
- **Pulp Ansible migration** (`bff4b56`, ADR 0226, `evidence/2026-12-20/pulp-ansible-bff4b56-local.json`).
- **Pulp npm migration** (`32834ac`, ADR 0225, `evidence/2026-12-20/pulp-npm-32834ac-local.json`).
- **Pulp gem migration** (`3804d1c`, ADR 0224, `evidence/2026-12-20/pulp-gem-3804d1c-local.json`).
- **Pulp Debian and Maven migration** (`fb8e442`, ADRs 0222 and 0223, DEFECT.0218, `evidence/2026-12-20/pulp-debian-maven-fb8e442-local.json`).
  Pulp Maven repositories used to plan as supported and copy nothing (DEFECT.0219 covers Maven checksum files).
- **Git LFS locks list through proxies and groups** (`955895b`, ADR 0221, `evidence/2026-12-20/gitlfs-lock-listing-955895b-local.json`).
  Before, `git lfs locks` through either reported no locks.
- **Authentik provisions accounts over SCIM** (`d6dd1e0`, ADR 0220, `evidence/2026-12-20/scim-authentik-d6dd1e0-local.json`).
  Its schema-less PATCH messages are now accepted, so renames reach cratectl.
- **Cargo's legacy git index** (`54dc872`, ADR 0219, `evidence/2026-12-20/cargo-git-index-54dc872-local.json`).
  Stock cargo publishes and fetches through a hosted registry's git index.
- **Git LFS proxies replicate what they cached** (`8528901`, ADR 0197, `evidence/2026-12-20/gitlfs-proxy-replication-8528901-local.json`).
  A hosted replica pulls the objects stock git-lfs fetched through a proxy.
- **RubyGems signatures under a signature policy** (`2585248`, ADR 0218, `evidence/2026-12-20/rubygems-signatures-2585248-local.json`).
  Hosted, proxy and replica RubyGems repositories verify gem signatures as
  `gem install -P HighSecurity` does, and stop serving a gem whose root is
  no longer trusted.
- **RubyGems proxy search withholds what policy withholds** (`24f8429`, ADR 0217, `evidence/2026-12-20/rubygems-withheld-24f8429-local.json`).
  Stock gem search through a proxy no longer lists a release the proxy
  denies or holds for review.
- **RubyGems proxies of rubygems.org, and their replication** (`0605839`, `6fbf2e1`, `evidence/2026-12-20/rubygems-proxy-0605839-local.json`).
  Stock Bundler installs from rubygems.org through a proxy again
  (DEFECT.0216: every release was skipped for its `created_at` attribute),
  and a proxy replicates the gems it cached.
- **NuGet search through proxies and groups** (`eb831c5`, ADR 0216, `evidence/2026-12-20/nuget-search-eb831c5-local.json`).
  Stock dotnet package search finds packages through NuGet proxies, which
  forward to their remote's search under current policy, and groups, which
  list each package from the member that owns it.
- **NuGet registrations through proxies and groups** (`7e2b667`, ADR 0215, `evidence/2026-12-20/nuget-registrations-7e2b667-local.json`).
  Stock PowerShell finds and installs modules through NuGet proxies and
  groups. A proxy describes stored versions from their own nuspec, so they
  resolve during a remote outage.
- **Nix retention keeps closures** (`f45baf3`, ADR 0214, `evidence/2026-12-20/nix-retention-f45baf3-local.json`).
  Keep-one retention retires older store paths but never one a kept path
  references; stock nix-store substitutes the kept closures.
- **Notation signature timestamps** (`a92008b`, ADR 0213, `evidence/2026-12-20/notation-timestamps-a92008b-local.json`).
  A signature policy can require RFC 3161 timestamps from named
  authorities; stock notation and a stock OpenSSL authority prove it.
- **NuGet replication over HTTPS** (`34305a0`): stock dotnet pushes and
  restores over TLS while the replica pulls over TLS.
- **SPDX 3.0 SBOMs** (`573d8c8`, ADR 0212, `evidence/2026-12-20/spdx3-sboms-573d8c8-local.json`). Stock syft's
  SPDX 3.0 JSON-LD attaches and normalizes beside SPDX 2.3 and CycloneDX.
- **Hosted Bazel module patches** (`664d6fb`, ADR 0211, `evidence/2026-12-20/bazel-patches-664d6fb-local.json`).
  Patches uploaded before a version's archive are sealed by it; stock Bazel
  applies them through hosted, group and replica repositories, and a denied
  patch withholds the version.
- **Terraform proxies serve modules kept in git** (`8d2f306`, ADR 0210,
  `evidence/2026-12-20/terraform-git-modules-8d2f306-local.json`). With `module_git_archives`, a proxy caches a git
  location's commit or tag as the host's archive. Stock OpenTofu applied
  modules through it, including cloudposse/label/null from both public
  registries with GitHub's own archive bytes.
- **Hosted Terraform mirrors** (`109337a`): stock OpenTofu and Terraform
  install providers from a hosted repository's own network mirror.
- **LuaRocks rock signatures** (`bb8e803`, ADR 0209, `evidence/2026-12-20/luarocks-signatures-bb8e803-local.json`).
  Stock `luarocks upload --sign` and `install --verify` work against
  hosted, group, proxy, replica and release-stage repositories. A
  signature must bind its file's bytes, and is served only while its file
  is. At the parent no signature was served.
- **Conan proxies replicate what they cached** (`f28a1bf`, ADR 0197,
  `evidence/2026-12-20/conan-proxy-replication-f28a1bf-local.json`). Stock Conan deployed greeter with words' exact files from a
  replica of a proxy; a recipe no client fetched stayed away, and a denial
  at the proxy withdrew words. At the parent the replica's pass was refused.
- **CRAN replication verified at `72209eb`, correcting the review**
  (149 verified).
  - The review had held the row for DEFECT.0195, a Linux stock R
    installation failure. That defect was repaired by private R support
    directories, replayed at fc54a58, and has not recurred.
  - Both CRAN replication journeys passed in the accepted campaign with
    stock R 4.3.3 on amd64 and arm64, plainly and under the race detector.
- **CI selection.** The verification review log no longer starts the full
  native campaign (`a2026a4f`); like the other ledgers, nothing reads it at
  runtime.

## 2026-12-19 progress

A whole qualification campaign at one candidate is now accepted:
`72209eb`, which carries schema 22. The 249 rows whose remaining step was
such a campaign are reviewed against it one by one, since most rows' limits
still name work besides it; the first 35 are reviewed above.

- **Schema 22 is whole-campaign accepted at `72209eb`** (run 50554197403).
  All six workflows that its push selected passed: CI, the JVM, Go module,
  Go export and OCI clients, and controlled upgrades. The exact-source
  verifier accepted their 26 original jobs, and each job log, downloaded
  separately, matched its SHA-256. The first dispatch at `4c60b0d` was
  refused (DEFECT.0210). The verifier had not followed three CI changes of
  2026-12-17 and 18: the integration targets' new package summaries, the
  arm64 record of journeys not run there, and the conformance and console
  check counts. Every campaign since `e6ab856` would have been refused the
  same way. `460411f`, `7c6d0ae` and `900c2cc` repair it, each change with
  tests, and the same six runs were accepted unchanged. Migration 22 is now
  frozen; the next schema change starts migration 23.
- **Pub, Ansible and Swift groups replicate** (`0668952`, ADR 0202;
  FMT.PUB.GROUP, FMT.ANSIBLE.GROUP, FMT.SWIFT.GROUP). A group of these
  formats now serves a replication feed of its hosted members' archives,
  each only from the member that owns its package by the group's own rule,
  so a replica receives exactly the bytes the group serves. In each
  journey two members published the same names with different bytes; the
  feed, read whole or one entry a page, named only the owners' archives,
  and stock dart 3.14.2, ansible-galaxy 2.22.0 and SwiftPM (Swift 6.4,
  requiring signatures) resolved the owners' bytes from a replica in
  another tenant. A second pass changed nothing and a denial at an owner
  withdrew its archive, plain and under the race detector. Two negative
  controls failed the Pub journey: a feed ignoring ownership, and content
  read from a non-owner. All 74 replication journeys still pass. Linux
  replay is next.
- **Every integration test passed at `72209eb`** (run 50528369873): 973 on
  amd64 and 965 on arm64, plain and under the race detector, with the
  Vagrant and Nexus journeys on amd64 only. Stock-client conformance passed
  686 assertions through every mode on both architectures, so DEFECT.0209's
  repair is replayed on Linux. The Pulp migration journeys and `cratectl
  --all-pages` passed on all four legs, so MIGRATE.PULP and UX.CLI replay
  too.
- **The 2-hour soak passed on the standard profile at `4c60b0d`**
  (QUAL.SOAK24H). 100 tenants with 1,000,300 seeded version records
  published 14,407 objects of the standard size mix, verified 57,603 reads
  by digest and listed 1,435 pages without an error, one tenant offering
  half of every kind of operation. No tenant was starved: each tenant's
  median response time, counted from when each operation was due, was 10.1
  to 13.9 ms against 11.8 ms overall, and the other tenants' integrity
  checks finished within 4.5 seconds while the busy tenant's own backlog
  twice reached about 85 jobs and drained. Memory held: server 0.97 times
  its first window, live heap 1.03 times, worker 0.97 times. Every tenant's
  queues drained in 0.4 seconds after the load stopped, and all 29,514
  worker jobs succeeded the first time. It ran on a shared Mac with every
  tier on one host and no scanning, replication or maintenance load; a
  native Linux host of the profile's size is next.

- **The 2-hour soak passed at `e62beff`** (QUAL.SOAK24H, GOAL.md section
  17). The owner converted the soak from 24 hours to 2 hours, because the
  compute for 24 hours is not available now; its other criteria stand.
  With a worker beside the server, it published 14,401 objects, verified
  57,600 random reads by digest and listed 1,440 pages without an error.
  Over its first and last 30-minute windows, server memory was 1.04 times
  the first window's, the live heap 1.14 times and the worker 1.02 times,
  against a 1.5 limit. No queue ever held more than one job, and every
  worker job succeeded the first time. Server memory was still rising about
  1.2 MiB an hour at the end; the stopped 9.1-hour run at `7f18ae5` rose
  the same way for three and a half hours, then levelled at about 43 MiB.
  That run's 44 errors were publications answered 503 while the host disk
  was full. The row stays implementing: the 2-hour run used one tenant,
  4 KiB objects and an empty database on a shared Mac, so tenant starvation
  and the standard profile's dataset are untested, and it has not run on
  native Linux.
- **The soak now runs on the standard profile, so it can catch tenant
  starvation** (QUAL.SOAK24H). `scripts/soak.py` seeds 100 tenants and
  1,000,000 version records over the standard size mix. It drives every
  tenant with its own credential and pacing, and one tenant offers half of
  every kind of operation; the worker holds one credential per tenant. A
  tenant is starved, and the run fails, when its median response time,
  counted from when each operation was due, is above three times the median
  of all tenants plus 25 ms, or its 99th percentile is above three times
  the overall one plus 250 ms. The same holds for its median integrity
  delay, from requesting a publication to its integrity check finishing,
  against three times the overall median plus 5 seconds. Every tenant's
  queues must also drain within 10 minutes of the load stopping. 17 unit
  tests cover the verdict and the dataset arithmetic, and a 4-minute check
  with 4 tenants passed before the 2-hour run above.
- **Linux CI replayed 228 rows' local evidence** (`2acf086`, run
  50498956479). This was the first run since `6e80e06` let the race leg and
  the conformance journeys run after a failure. On amd64 all 970
  integration tests passed, plain and under the race detector. On arm64 961
  of 962 passed both ways; the Vagrant and Nexus journeys run on amd64
  only, since that software publishes no Linux arm64 build. The arm64
  failure was the packagist.org Composer journey: the runner's resolver
  answered api.github.com with 127.0.0.2, and the proxy rightly refused a
  loopback address. The same journey had passed on the same image three
  times before, and passed again at `445b2c8` (run 50499578376), where every
  integration test passed on both architectures. With that run the two
  Composer rows replayed too, so every journey behind 228 rows' local
  evidence has passed on all four legs. Rows whose next action was a Linux
  replay now name a whole qualification campaign, schema 22's acceptance or
  the work that remains; 33 rows still name a replay. The repairs of
  DEFECT.0205 to 0208 passed too, including stock dnf against the public
  Fedora mirror through a cold RPM proxy.
- **Conformance follows first-request quarantine** (`e62beff`,
  DEFECT.0209). The conformance journeys then failed on both architectures
  at their first review check, and no later mode ran. The check still
  expected a review-required npm proxy to hide versions it never fetched,
  which ADR 0173 changed. The npm and PyPI checks now follow the ADR:
  never-fetched versions are listed, a first request stores the bytes for
  review and is refused, held bytes leave the metadata, and allowed ones
  return. The old checks fail against the same server. From binaries built
  at the clean candidate, the corrected modes pass, and a full local run
  passed 402 checks before its NuGet mode, which needs the .NET SDK that
  this workstation no longer has.
- **The CLI reads every page** (`1418dba`, ADR 0201, UX.CLI). `cratectl
  --all-pages` follows a management list's cursors and writes every item
  as one document, within the response limit. It accepts only a list read.
  The journey against a real server passed, also under the race detector,
  and failed with a build that stopped after the first page.
- **A second scanner accuracy corpus** (`c609039`, SEC.CORPUS-FP-FN). 110
  advisories from the second half of 2025 scored precision and recall 1.0.
  The first-half corpus, rebuilt from freshly fetched archives, scored as
  before: precision 0.968 and recall 1.0. Its two false positives are Go
  releases that the Go vulnerability database labels differently.
- **Records.** Linux CI replays of the credential rotation and revocation,
  RubyGems search and hosted, and five CocoaPods rows were recorded by
  hand. DEFECT.0189 (the sbt 2 bootstrap) has not recurred in 19 runs since
  its mitigation. The capacity guide said database pools default to 64
  connections per node; they default to pgx's max(4, CPU count), set with
  `pool_max_conns` (`a89e11a`).

- **The 24-hour soak failed its memory criterion** (`b61014d`,
  QUAL.SOAK24H). A worker ran beside the server, as the install guide runs
  them. The full 24 hours ran with no operation error: 172,801
  publications, 691,202 digest-verified reads and 17,280 listing pages. The
  worker kept every queue under 50 jobs. But server memory rose about
  3.8 MiB an hour for eleven hours, from 42 MiB to a plateau of 78–80 MiB.
  The harness fails a final hour above 1.5 times the first, and this run
  reached 1.88 times. Heap profiles of the real server under the soak's mix
  traced the growth to the verified-read cache. At that commit it kept
  expired entries until it held 65,536, about 20 MB. A later commit,
  `f58d4c4`, already evicts them as new ones arrive. A new 24-hour soak
  runs at a candidate with that fix.
- **Large objects meet their target on the workstation** (`22ff43d`,
  `4f005e7`, QUAL.STANDARD-PROFILE). cratectl's metrics and protocol
  response writers hid `io.ReaderFrom`. `http.ServeContent` therefore could
  not use sendfile and copied every stored object through 32 KiB buffers.
  The writers now pass it through. The profile now also reads the same
  stored file from a standard-library server that sends with sendfile, in
  turn with cratectl and stock `http.server`, and holds both sizes to 80%
  of the faster path. cratectl reached 104% (1 GiB) and 103% (10 GiB) of
  it, with daemon memory flat at 95 MiB.
- **Warm metadata reaches 1,000/s, but its tail misses** (QUAL.STANDARD-
  PROFILE). On a quiet host the median read took 4–6 ms, yet p99 stayed
  at 0.36–1.7 s. The slow requests came in 2–3 second episodes in which
  requests queued for the server's database connections, since each read
  holds one for three gated transactions in turn. Other projects' load on
  this shared workstation made consecutive runs range from 377/s to
  1,000/s, so the target needs the dedicated sized host.
- **A vouched warm read runs two gated transactions** (`cbe3f42`, ADR 0199,
  QUAL.STANDARD-PROFILE). A warm hosted read ran three gated transactions
  in turn: access, its selection, and a guard that read the selection again
  after the bytes were checked. When the verified-read cache vouches for
  the bytes without hashing them, and the read is a plain hosted selection
  at the request's source snapshot, the selection itself now guards the
  read. With every statement logged at 50 reads a second, a read runs 20.3
  statements in 2.04 transactions instead of 31.3 in 3.04. Alternating runs
  of both builds did about 32% less database work per read, measured in
  each run's own fingerprint-gate median: about 2.8 ms down to 1.9 ms at
  the quietest run's costs. A real-PostgreSQL test counts the transactions
  and refuses a stale source snapshot; it fails when the guard always runs.
  The full server suite passed apart from journeys that need native Linux
  or a Flutter SDK on PATH. Re-run at 1,000/s (`42c9be9`), the workstation
  served 992/s with a 5 ms median, but p95 598 ms and p99 732 ms: other
  load starved PostgreSQL of CPU in four episodes. PostgreSQL used about
  2.7 ms of CPU per read, down from 3.1 ms.
- **Linux CI's template journeys** (`9626b42`, `a8b844e`, REPO.CLIENT-
  CONFIG). At `817411e` four journeys failed on both architectures. Two
  already had fixes: the Go checksum test (`1b07c62`) and the Go template,
  whose read-only module cache broke cleanup (`9626b42`). Bazel: GitHub's
  runners install bazelisk with npm, as a node script, and the journey's
  PATH left out node. It now keeps the launcher's directory, as a user's
  PATH does. LuaRocks: Ubuntu 24.04's LuaRocks 3.8.0 cannot run `luarocks
  config check_certificates true`. On Lua 5.1 it saves the setting, then
  fails printing it and exits with status 99. The template and the guide
  now add the line to the user's configuration, which works with 3.8.0 in
  an Ubuntu container and with 3.13.
- **Pulp RPM, Python and container repositories migrate** (`9ca4f59`,
  `a7999b2`, ADR 0200,
  MIGRATE.PULP). `cratectl migrate-pulp` moved only file repositories. It
  now maps RPM repositories to hosted RPM repositories and Python
  repositories to hosted PyPI repositories. An RPM is published at its
  canonical location and downloaded from wherever its Pulp publication's
  layout serves it. Against a real Pulp 3, two stock-built RPMs, one from a
  flat publication and a wheel migrated with digest checks. Stock dnf then
  installed a migrated package from cratectl, and stock pip downloaded the
  wheel. A container repository maps to a hosted OCI repository under its
  distribution's path. The importer answers Pulp's registry token challenge,
  only from Pulp's own host, and follows its blob redirects. Stock oras
  pulled the migrated tags from cratectl with the pushed digests.
- **CI keeps a failed run's other evidence** (`6e80e06`). After a failed
  plain integration step, CI skipped the race detector run and the
  conformance journeys, so one failing test left a run with no race leg to
  replay. They now run unless the run is cancelled; the job still fails.
- **A Go checksum test expected the old cancellation** (`1b07c62`). Native
  Go CI at `817411e` failed because the test still expected a cancelled
  caller to end its fill. It now checks that the fill outlives the caller
  and completes with full trust.
- **Proxy fills outlive their reader** (`ebe2663`, ADR 0198, DEFECT.0208).
  On two amd64 CI runners, stock dnf5 could not load Fedora's 35 MB
  primary metadata through a cold RPM proxy. A proxy answers only once it
  has the whole verified file. dnf gave up after 30 seconds without data,
  that cancelled the fill, and its retries got 502. A fill now goes on
  after its reader leaves, within its slot, lease and a 30-minute limit,
  and retries join it. A stock-dnf journey against an origin slower than
  dnf's timeout failed as CI did without the change, and passes with it.
  The public Fedora journey uses dnf's default timeout again.
- **Every console client template runs as copied** (REPO.CLIENT-CONFIG).
  Stock Chromium copied each format's template from the console, and it ran
  as written with its stock client over HTTPS. That covers every format
  except Hex, which stays owner-gated. Clients that trust only the
  platform's store ran in Linux containers with the operator's CA
  installed: SwiftPM, CocoaPods and dart everywhere, and Go and dotnet off
  Linux. The journeys exposed five faults:
  - stock luarocks checks no certificate by default, so the template sent
    tokens over unverified TLS. It now turns the check on and publishes
    with curl, since `luarocks upload` never checks one (`41c3899`).
  - the generic download had no `--fail`, so a refused credential was
    saved as the artifact (`3053503`).
  - NuGet's push named the feed URL. It read the service index without
    credentials and got 401; it now pushes through the configured source
    (`4085afe`).
  - Swift's login named the registry URL, which SwiftPM posts to as given
    (404); it now names the login endpoint (`2f6c807`).
  - the Berkshelf journeys accepted the Chef license, which Berkshelf
    never needs (`e519e65`).
- **Every analyzer launch is confined** (`18a0d8e`). Landlock confines one
  thread, and exec keeps that thread's domain. The launcher could confine
  one OS thread and exec from another, so about one analyzer in a thousand
  started unconfined. It now confines and execs on one locked thread and
  refuses to run if the thread changed.
- **Proxy freshness** (`8de9dc9`, `309a9ee`, `03f51c9`). Helm, Pub, Ansible
  and RubyGems proxies now serve catalogs that are never fresh or have
  turned stale. Fourteen fills that dropped the stale window keep it,
  honouring an origin's `no-cache`, `must-revalidate` and `Vary: *`. A
  VCS fill now serves an object a concurrent fill stored, instead of
  failing with 502.
- **Proxy replication** (ADR 0197, `d302aa2`, `41c0a8b`, `aeea82a`). Helm,
  Pub, Ansible and Swift proxies serve replication feeds of what they
  cached. Stock helm, dart, ansible-galaxy and SwiftPM pull it from
  replicas.
- **Object store and tiering.** Object keys can be unwrapped through an
  AWS KMS-compatible service (`f22b49c`). An archived repository's bytes
  can move to the object store (`eb54edc`), and tiering can run on a
  schedule (`ab1da18`, ADR 0191). Administrators can audit bucket copies
  and repair them from verified local copies (`c57504e`, ADR 0189).
  Integrity sweeps now check tiered copies in the bucket (`4361864`, ADR
  0190). A separate worker now has the object store, so its reclamation
  removes bucket copies too (`f5a7390`, DEFECT.0207).
- **Releases** (`fd30641`, ADR 0186, DEFECT.0206). Bundles carry VCS tags,
  and releases of up to 4 MiB documents. Above about 250 files a release
  could not be signed or imported before.
- **Code analysis and impact.** The scan agent analyzes JavaScript with
  ESLint and eslint-plugin-security (`313fef9`), JVM bytecode with
  SpotBugs and find-sec-bugs (`f294828`, ADR 0194), and Go modules with
  gosec (`b0908e7`, ADR 0195). Reverse impact carries each artifact's
  reachability, VEX and waiver evidence (`2dbfd59`, ADR 0192). The secret
  corpus covers twenty token formats (`30515be`).
- **Terraform provider network mirrors** (`cfe82bd`, ADR 0193). Stock
  OpenTofu and Terraform install providers through a hosted or proxy
  repository's mirror with their source addresses unchanged.
- **Console** (`7043fc9`, `b0a5de2`, `0b8e9af`, `02c5153`, `861bd85`,
  `eb6773a`, `81f1ffc`). The console now has Impact, Replication,
  Intelligence and Notifications pages, and the Releases page shows and
  manages distributions. Package inspection shows security evidence, and
  repository settings set vulnerability policies.
- **Operational health metrics** (`dfc1549`, ADR 0196). These cover
  replica lag, stale feeds, unassessed scans and queue depth.
- **CI repairs.** These fixed the controlled-upgrade gate (`387fe44`), the
  four Go export upgrade tests (`3b7606c`) and the Helm cm-push flake
  (`2b8bddc`). The Maven Sigstore journey now proxies CI's Central mirror,
  since Central refused a shared runner (`cc748e1`). The public Galaxy
  journey no longer counts bundled collections as installed (`817411e`).
  The Vagrant template journey is recorded as not native on arm64
  (`1c5597b`).

## 2026-12-17 to 2026-12-18 progress

The ledger is unchanged at 409 capabilities implementing, 38 planned and 3
implemented. None is verified until Linux CI replays the local evidence.

- **Reachability against the full Go vulnerability database** (ADR 0140).
  The reachability journey now also runs with OSV's complete Go feed of
  10,275 advisories. That exposed a defect (DEFECT.0205). osv-scanner read
  the Go standard library's version as syft records it, `go1.27.5`, which
  no advisory range can be compared with. So even a hello-world executable
  built with the newest Go got 169 false standard-library findings. The
  agent now scans the standard library at its purl's version. With the
  full feed, the executable that calls the vulnerable function is denied,
  and the one that only imports its package is allowed.
- **RubyGems and NuGet publication times** (ADR 0173). RubyGems proxies read
  release times from rubygems.org's versions API. NuGet proxies read them
  from registration leaves. Both now quarantine on first request under
  review, as npm, PyPI and Cargo do. Stock gem and stock dotnet each
  installed a 2020 release and could not install a minute-old one under
  the published clock. A review-required RubyGems proxy had refused its
  own versions index, so stock gem could install nothing through it; the
  index is now served.
- **Notation COSE signatures and revocation lists** (ADR 0184). A Notation
  policy now accepts COSE envelopes as well as JWS. It can also carry the
  authority's revocation lists. Stock notation signed two images, one in
  each format, with a certificate a stock OpenSSL authority issued. Both
  were served under a current list naming nothing. Both were refused under
  a list revoking the certificate, or a stale one, and served again
  without lists.
- **License policy over published packages.** Stock curl fetched lodash,
  @wordpress/hooks, requests and chardet from registry.npmjs.org and pypi.org,
  each pinned by digest. The scan agent's stock syft recorded the licenses
  their own metadata declares. A policy denying GPL-2.0-or-later and LGPL
  denied @wordpress/hooks and chardet, naming the license, and served the
  others with the registries' exact bytes. Lifting LGPL and re-evaluating
  served chardet.
- **VCS tags in releases** (ADR 0183). A release names a VCS tag. It
  records every object the tag reaches, up to its whole history, beside the
  manifest, which records their count and digest. Promotion re-checks each
  object under current policy, then copies them with the tag. Stock git
  pushed a tag reaching 4,707 objects. A denied object stopped promotion
  until the denial was lifted. Stock git then cloned the tag from the stage
  with its real object names and both commits. Pushes of more than 4,096
  objects had failed at an integrity batch limit; they are now batched.
- **Rekor v2 bundles and RFC 3161 timestamps** (ADR 0182). The npm, PyPI
  and Maven provenance policies now accept Sigstore bundles logged to Rekor
  v2. Such an entry must be exactly the one its signature makes, and must be
  included in a tree whose checkpoint the log signed. The signature is
  dated by a timestamp from an authority in the trusted root, and the
  certificate must be valid at every proven time. All 41 sigstore-conformance
  cases now behave as the suite expects. The stock npm, pip and Maven
  provenance journeys pass again.
- **Real advisories from the full OSV feeds** (`21f900e`, `7272d84`). The
  full-feed journey now also pins known-vulnerable npm and PyPI releases.
  The scan agent found CVE-2021-23337, CVE-2021-44906, CVE-2019-10906 and
  CVE-2018-18074, with scores, in today's complete databases. An OpenVEX
  statement and a waiver then suppressed two of them each.
- **New snapshots rescan on their own** (`a325523`, ADR 0164). After a
  snapshot import, the scan agent's queue offers every completed scan made
  against an older snapshot. Running the agent applies the new
  intelligence without a rescan request. Each scan keeps its decision
  until its new result arrives.
- **Landlock sandbox for the scan agent's analyzers** (`8843d8c`, ADR 0181).
  On Linux each analyzer runs through a launcher that confines it with
  Landlock. It may read system directories, its own installation and the
  staged inputs, write only its private directory, and make no TCP
  connections. In a Linux 7.0 container, a confined analyzer could not read
  a credential file or connect out. Stock syft, osv-scanner and gitleaks
  still did their work under it.
- **crates.io publication times** (`7ce1fd5`, ADR 0173). Cargo proxies
  record each sparse index entry's `pubtime`, so `maturity_clock:
  "published"` holds crates by when crates.io published them. A
  review-required Cargo proxy now quarantines on first request: it lists
  crates never stored and withholds stored ones not yet allowed. Stock
  cargo fetched the 2020 version and could not resolve the minute-old one.
  The Cargo conformance (80 checks) still passes.
- **Generated SBOMs** (`b8f3e1c`, ADR 0180). A vulnerability policy's
  `"generate_sboms": true` makes the scan agent generate SBOMs with a
  pinned syft for content that has none. It unpacks the verified bytes
  without running anything, catalogs them in its isolated directory,
  attaches CycloneDX and SPDX documents, then scans. If syft finds no
  package, the scan fails rather than reading as clean.
- **Vagrant, Bower, Git LFS, skills and Nix release promotion**
  (`10efae3`, ADR 0172). Twenty-nine formats now promote through releases,
  each checked with its stock client before and after promotion.
  - A Bower version brings the git objects of its commit, and no other
    version's.
  - A Nix store path is named by its `.narinfo`, which brings its NAR.
  - A promoted skill keeps its slug's owner. A slug the stage gives to
    another owner is refused.
  - VCS tags are not promoted: a tag needs every object it reaches, which
    can exceed a release's 1000 entries.
  - Ansible roles promote too (`470d050`). A collection's signature travels
    as its evidence, but a repository's signing key never does: the stage
    lists the signature once its own administrators publish the same key.
- **Hugging Face and Terraform provider release promotion** (`afc5fab`,
  `ff1ad66`, ADRs 0178 and 0179). Twenty-four formats then promoted through
  releases.
  - A release names a Hub revision by branch, tag or commit, and records
    the commit and every object it names. Promotion carries the revision,
    not its history. Stock `hf` 2.5.0 downloaded each promoted revision
    from the stage's `main`. After a second release moved `main`, the first
    revision still downloaded by commit. A rollback leaves the branch where
    it is.
  - A Terraform provider version is released whole, and promotion records
    it under the stage's own namespace, because a repository's name is its
    provider namespace. Stock OpenTofu 1.13.9 and Terraform 1.17.2
    installed it from the stage and locked the digests the publisher signed.
  - Release creation now says why it refused an entry.
- **The first live GitHub Actions identity exchange failed, and why**
  (`cb6b9f4`, DEFECT.0204). It answered 401, because key discovery for a
  policy without networks never connected, although the guide documents
  exactly such a policy for GitHub Actions. Such a policy now discovers
  keys at public addresses only. Against GitHub's real issuer, discovery
  reads its four keys. The identity workflow runs again on this change.
- **The 24-hour soak at `8cb9ac7` failed, and why** (`b61014d`). It ran the
  full 24 hours. Reads and listings never failed (691,200 digest-verified
  reads, 17,280 pages), and memory stayed near 38 MiB.
  - Publication stopped after 99,999 objects, at 13.9 hours. The harness ran
    `cratectld serve` without a worker, so nothing drained the events queue.
    It reached its default capacity of 100,000 jobs, and every later
    publication was refused with `503 durable_queue_full`, as designed.
  - The harness now runs `cratectld worker` beside the server, as the
    install guide does. It samples each queue's backlog and the worker's
    memory, and fails if the worker stops or falls behind.
  - A new 24-hour run started at `b61014d` on 2026-12-18 at 08:12Z. After
    its first minute it had no errors and an empty queue.
- **Helm provenance files** (`f4c7490`, `73277cd`). Charts signed with
  `helm package --sign` now carry their `.prov` file.
  - cratectl accepts a file only after its archive, and only when the
    signed message names that archive's digest. It refuses other bytes,
    and the file is immutable.
  - Stock `helm pull --verify` checks the signature against the publisher's
    keyring through hosted repositories, groups, pull replicas and proxies.
    cratectl checks the digest binding but holds no keys.
  - A proxy of the public charts.jetstack.io verified cert-manager v1.19.6
    against its maintainers' published keyring.
  - Chart versions may now carry the leading `v` that Helm accepts, as
    cert-manager's do. Such charts were previously refused.
- **Projection lag on the metrics endpoint** (`ea97dd2`). The scrape and
  OTLP export now report pending event projections across tenants and the
  oldest one's age. A narrow database function in the unaccepted migration
  22 supplies the numbers, under the schema gate. Against real PostgreSQL,
  the metric equalled both tenants' pending projections before and after a
  worker caught one up.
- **Rekor inclusion proofs; redirect sources; CI fixes** (`4386f70`,
  `37224d6`, `6d9e5e8`). Sigstore verification now also checks inclusion
  proofs against signed checkpoints. Upstreams may name `redirect_sources`
  for CDN mirrors. CI installs the helm-push manifest matching its helm,
  which fixes the ChartMuseum journey on Linux, and the CocoaPods CDN
  journey reports every redirect chain it sees.
- **Maven Sigstore bundles; upstream User-Agent** (`232f0eb`, ADR 0177).
  Maven repositories can require `.sigstore.json` bundles from accepted
  publishers; stock Maven resolves signed artifacts through a Central proxy
  and is refused unsigned ones. Upstream requests now name cratectl, since
  Maven Central throttles Go's default User-Agent.
- **Content selector expressions** (`ac38c8d`, ADR 0176). Selectors may be
  `csel:` expressions over format, path and Maven coordinates; stock Maven
  resolves only the granted groupId.
- **Verified PEP 740 provenance on PyPI proxies** (`2f7f06a`, ADR 0175). The
  same trusted-root and identity policy verifies PyPI's attestations; stock
  pip installs sampleproject from pypa/sampleproject and is refused files
  without accepted provenance.
- **Verified npm provenance policy** (`034a0f3`, ADR 0175). cratectl
  verifies keyless Sigstore bundles offline against an operator-supplied
  trusted root. An npm proxy can require SLSA provenance from accepted
  publishers; others are refused and withheld. Stock npm installs semver
  with its node-semver provenance through a proxy of registry.npmjs.org.
- **Quarantine notifications** (`715021c`, ADR 0174). A scan evaluation
  that newly denies content journals `artifact.quarantined`, which tenant
  webhook endpoints can receive. Secret findings are notified without their
  values.
- **Maturity from upstream publication; first-request quarantine** (`76d4c99`,
  ADR 0173). npm proxies record each version's registry time, and a
  policy's `maturity_clock: "published"` holds only recently published
  versions. A review-required npm proxy now lists never-fetched versions,
  so their first request brings them into review, and withholds held ones.
  PyPI proxies do the same, from a JSON index's upload times (`cd2c14e`).
- **Puppet release promotion** (`14bf7ad`, ADR 0172). Stock OpenVox installs
  promoted modules from the stage. Twenty-three formats now promote
  through releases.
- **Chef and Conan release promotion** (`e011230`, ADR 0172). A Conan
  entry brings whole revisions bound by their manifests. Stock Berkshelf and
  conan install promoted packages from the stage.
- **CocoaPods and Bazel release promotion; promotion carries properties**
  (`11108f7`, ADR 0172). A pod's archive and podspec travel together.
  Artifact properties, including a Bazel module's yank state, reach the
  stage. Stock pod and Bazel resolve promoted modules from the stage.
- **CRAN release promotion** (`c0daea2`, ADR 0172). Stock R lists the
  stage and downloads promoted packages with their bytes.
- **Swift release promotion** (`1b49b8b`, ADR 0172). Stock SwiftPM
  resolves and runs promoted packages from the stage. Terraform providers
  stay unpromotable: a provider's namespace is its repository's name.
- **Dart, Galaxy, LuaRocks and Terraform module release promotion**
  (`f5f76c5`, ADR 0172). A rock brings its rockspec. Stock dart,
  ansible-galaxy, luarocks and OpenTofu resolve promoted packages from the
  stage and could not before promotion.
- **Cargo, NuGet and Go release promotion** (`f3802ac`, ADR 0172).
  Releases now promote crates, NuGet packages and Go modules. A Go entry
  carries its ZIP, go.mod and info together. A crate new to a stage brings
  its owners, and a crate the stage spells differently is refused with
  `409 release_conflict`. Stock cargo, dotnet and go resolve promoted
  packages from the stage and could not before promotion.
- **Malicious-package detection across seven ecosystems** (`8ed0d49`). The
  OpenSSF feed measurement now covers RubyGems, NuGet, crates.io, Go and
  Maven as well as PyPI and npm. Every sampled record was detected (100 per
  large ecosystem, all 26, 25 and 2 for the small ones), and every control
  was allowed.
- **Maven signature policy** (`424640e`, ADR 0171). A Maven repository can
  pin OpenPGP keys and then serve artifact files only with a verifying
  `.asc`, checked by a streaming verifier. Stock Maven resolved a
  GnuPG-signed library and was refused unsigned and rogue-signed versions.
- **MPL-2.0 Go client SDK** (`cca9faa`). `pkg/cratectl` is a standard-library
  Go client for repositories, uploads with properties, search and
  releases, with typed errors and no redirects. It drove a real registry
  end to end. The architecture check keeps `pkg/` MPL-2.0 and free of
  core imports.
- **Package metadata search** (`79b2bb0`). Tenant search can find a package by
  the name its format's metadata gives it, optionally narrowed by version
  and format, across 15 formats and with the usual access rules. Stock npm,
  twine and gem publications were found by name, version and normalized
  PyPI name.
- **Scheduled CAS reclamation** (`1721235`, ADR 0170). The worker can reclaim
  unreferenced stored objects on an interval, as the administrator who
  consented. Each run inventories storage, then previews and applies a
  reclamation, with the same safety rules as a manual one. A run removed
  two aged orphans, kept referenced and recent objects, and a lapsed
  administrator's schedule disabled itself.
- **SCIM owner teams** (`dd02045`, ADR 0169). Repository owners can include
  SCIM groups; their active members own the repository while they stay in
  the group. With the stock SCIM client, ownership followed membership
  changes at once without touching credentials.
- **Native property capture** (`a25458b`). Generic and Maven deploys take
  Artifactory-style `;key=value` matrix parameters as artifact properties,
  set in the publication transaction. A download naming properties is
  served only if they match. Stock curl and stock Maven deploys recorded
  them.
- **Discovered workload keys and CI build attribution** (`8d14676`,
  ADR 0168). Trust policies can discover an issuer's keys from its OpenID
  configuration and follow key rotation. A build recorded with an
  exchanged credential names the CI identity that made it. A new identity
  workflow exchanges a live GitHub Actions token; that run is not yet
  recorded.
- **Release evidence with assessments** (`dbb4953`, ADR 0167). Evidence
  bundles now carry each artifact's scan, SBOM and VEX digests, plus the
  journal events that recorded them. They also describe the manifest's
  signatures and attestations. Release and assessment events are found
  through new indexes. `cratectl release-verify` checked SBOM and VEX
  evidence against an OpenSSL-signed journal checkpoint, and refused
  changed or unjournaled assessments.
- **Helm, RubyGems, Composer and conda promotion** (`b1e1ff7`, `e8221f7`).
  Release entries in these formats must be packages that the hosted index
  can list, and they are promoted with their validated metadata. A Helm
  chart's provenance file comes with it as evidence. After promotion, stock
  helm pulled and verified charts from the stage, stock gem and composer
  installed from it, and pinned micromamba downloaded a dependency graph
  with exact bytes.
- **OCI promotion with evidence** (`6023ccc`, ADR 0166). A release can
  name an image by tag; it records the digest plus the image's signatures
  and attestations. Promotion copies the whole image graph and that
  evidence, then tags the image with its version and `latest`. Under the
  stage's signature policy, stock curl pulled the promoted images, and
  stock cosign 3 and cosign 2 verified them there. Rollback moved `latest`
  back. Deleting promoted evidence put the release at risk.
- **npm registry signature policy** (`ce21fe5`). An npm proxy can pin the
  registry's signing keys, and cratectl then serves only versions whose
  registry signatures verify. With registry.npmjs.org's keys pinned, stock
  npm installed real signed versions. A version with a forged signature was
  withheld and could not be installed.
- **PyPI and npm promotion** (`1cd27d9`, `63d76a1`). Releases now promote
  PyPI distributions, which stock pip then installs from the stage, and npm
  versions. A promoted npm version becomes `latest` at the stage, and a
  rollback moves it back; stock `npm install` followed each promotion and
  the rollback. OCI and the other index-derived formats remain.
- **Release evidence gates** (`4d2d024`). A stage can require every artifact
  to be allowed, by review or scan, and to come from a recorded build.
  Promotion stays pending, naming the missing evidence, and a denial of the
  bytes denies it. Format-aware promotion remains for the seven release
  rows.
- **Legacy cosign tag signatures** (`1329e56`). Signature policies now count
  `sha256-DIGEST.sig` signatures and `.att` attestations from cosign 1 and 2,
  under trusted keys or certificate roots. They also serve those manifests,
  so clients can still verify. With stock cosign 2.6.6:
  - signed and attested images were served, directly and through a group;
  - rogue-key and unsigned images were refused;
  - the consumer's own `cosign verify` worked under the policy.

  The five RELEASE signature rows now need only the Linux replay.
- **Certificate-chain trust for cosign** (`1ee1e6c`). Signature policies can
  trust a customer's root certificates and required identities instead of
  bare keys; verification stays offline. Stock cosign signed and attested
  with a certified key. Pulls were served directly and through a group.
  Another root, another identity and an unsigned image were refused.
- **Signature policies through groups** (`4a00ff8`). A pull through an OCI
  group used to skip the hosted member's signature policy, serving images
  that a direct pull refused. A group now applies the policy of the member
  that holds the image. The stock cosign journey shows unsigned, rogue-key
  and incompletely attested images refused through the group. Without the
  fix, the journey fails.
- **Child spans** (`388b541`, ADR 0162). A traced request now records its
  database transactions, blob reads and writes, and upstream round trips as
  child spans, with fixed names only. The new `internal/spans` package
  uses only the standard library, so the store, blob and upstream layers
  gain no telemetry dependency. The stock OpenTelemetry Collector
  re-exported a child span under its request span. This completes OPS.OTEL's
  implementation; Linux replay remains.
- **Templated access** (`c8cb3fd`). Repository templates can now give each
  new repository its grants and owners. The creating transaction applies
  them, and the creation journal records them. With a restricted template:
  - stock twine published with its write grant, and stock pip installed
    with its read grant;
  - actors without a grant, and the content-less owner, were refused;
  - the owner could grant read on the new repository.
- **Scheduled purges** (`a50ae62`, ADR 0165). An administrator can schedule
  purges of a repository's long-retired content, consenting to future
  purges. The worker runs each one as that administrator and journals it.
  A schedule whose administrator's credential no longer authenticates
  disables itself instead of purging. With stock curl, scheduled runs
  purged two aged files, one per run, and left held and recent ones alone.
  An expired administrator's schedule stopped with the reason recorded.
  Migration 22 now has 94 tenant tables.
- **Scheduled re-evaluation** (`e09ebae`, `4125ce6`, ADR 0164). Decisions
  that time alone should change used to wait for a scan or policy change.
  The worker now evaluates scans again when any of these happens, and
  journals each batch:
  - A maturity period ends.
  - A waiver expires.
  - A feed's snapshot ages past its limit.

  In the assessment journey:
  - Held clean content was served 20.6 seconds after it was stored, under
    a 20-second period.
  - An expired waiver's finding denied its content again 5.8 seconds
    later.
  - A snapshot backdated past the limit made the content it allowed
    unassessed 1.1 seconds later, including content allowed through VEX.
- **LDAPS and nested directory groups** (`9ab186a`). Stock OpenLDAP served
  `ldaps://` and StartTLS under a CA the tenant configured. Stock curl
  signed in as a writer through a group two levels down and as a reader
  through a membership cycle; both count only with `nested_groups`. A CA
  that did not issue the directory's certificate refused every sign-in.
- **npm registry signatures and provenance through proxies** (`2aac0ab`,
  ADR 0163). An npm proxy relays each version's registry signatures and
  serves its upstream's signing keys. It also serves each version's
  attestations, after checking that they name that version and tarball.
  Through a proxy of registry.npmjs.org, stock `npm audit signatures`
  verified 3 registry signatures and 2 packages' provenance. Through a
  group, npm reported a hosted package as unsigned. A forged signature was
  relayed unchanged and npm reported it invalid. cratectl refused
  attestations listed for another version. cratectl signs nothing;
  policy that requires signatures or provenance remains.
- **Sign-in through Keycloak with a required second factor** (`d2d416f`).
  Through stock Keycloak 26.8.3 in stock Chromium, a tenant that requires
  multi-factor authentication admitted an account that also answered a
  TOTP prompt; Keycloak reported its `amr` claim. A password-only account
  was refused. This is also the first Chromium-driven OIDC console
  sign-in.
- **Secret scan repaired** (`70352fa`). The history scan had flagged the
  regression case for the Conan exception (`6ddea2d`), and every CI run
  from that commit on failed its scan job. A commit-scoped exception
  repairs it. The security campaign's expected fixture count is now 342.
- **Request traces and event logs over OTLP** (`744684c`, `a0dee14`, ADR
  0162). cratectld can export one span per sampled request. A request with
  a W3C `traceparent` joins its caller's trace. Authorization refusals,
  server errors and aborted requests are also exported as log records.
  Neither ever names a path, tenant or package, and both use bounded
  buffers. The stock collector re-exported a span and a refusal record in
  the caller's trace.
- **Concurrent Conan uploads** (`dd2beba`). Two stock Conan clients holding
  the same archives uploaded one revision at once, three times; every
  upload succeeded and one revision was stored. Other archive bytes for a
  stored revision are refused (409), as documented.
- **OTLP push to a live collector** (`0fc7eb3`). cratectl pushed OTLP/HTTP
  to the pinned stock OpenTelemetry Collector on a loopback port, and the
  collector re-exported the series, including the projection gauges.
- **CI secret scan fixed** (`6ddea2d`). From `372e11f` the scan read the
  Conan journey's environment variable names as credentials. A two-match
  exception now covers that line, and four new regression cases keep it
  narrow.
- **Linux CI at `70641e4` is green** (run 50227590342). Every job passed:
  821 integration tests on amd64 and 815 on arm64, plain and under the race
  detector, with none failed or skipped. 213 rows whose local evidence
  predates that commit now have per-test Linux evidence. The run includes
  the public CocoaPods CDN journey, which still fails intermittently in other
  runs.
- **Flaky retry-window checks fixed** (`1c13b93`, `78ffbff`). The Ansible
  and RubyGems proxy journeys check that a failed fill hides its version
  during its two-second retry window. A slow arm64 runner at `4aebda0`
  listed the version after the window had closed. The checks now retry only
  when the listing came more than 1.5 seconds after the failure.
- **A second SAML identity provider** (`fb14cca`). Stock SimpleSAMLphp
  2.5.6 now signs tenants in through stock Chromium, beside Keycloak, with
  plaintext and encrypted assertions. CI installs the pinned release.
- **Encrypted SAML assertions** (`51ac615`, ADR 0144). With the operator's
  own key and certificate, cratectl publishes an encryption certificate in
  its SP metadata and decrypts assertions encrypted to it. It refuses weak
  or mis-specified algorithms (RSA 1.5, Triple DES, OAEP hashes its library
  would mishandle). A tenant may require encryption. Stock Keycloak 26.8.3
  encrypted a tenant's assertions and stock Chromium signed in through
  them; replayed and altered responses were refused.
- **Composer proxies of packagist.org** (`88c8e93`, ADR 0161). packagist.org
  lists GitHub archives with no checksum, so a Composer proxy offered
  nothing from it. With `composer_first_fetch_pins`, a proxy now offers such
  versions. The first download fixes each archive's bytes; a later refill
  with other bytes is refused and the cached archive is kept. Stock Composer
  2.11.4 installed psr/log 3.0.2 from packagist.org through a proxy and a
  group, following GitHub's redirect to codeload. Proxies without the
  setting are unchanged.
- **ChartMuseum uploads** (`1964f26`). Hosted Helm repositories accept
  ChartMuseum's upload API, so the stock `helm cm-push` plugin (0.11.1)
  publishes with the same checks as `PUT`. Groups and proxies refuse it.
- **Evidence correction** (`c1f0563`). Nineteen local records said the
  `cratectld` binary served their journey. Those journeys actually run the
  server inside the test process. Each record is corrected and dated.
  - The same commit also included an in-progress snapshot of the soak report
    by mistake. `b61014d` replaced it with the completed report.
- **Public CocoaPods CDN on CI.** Only Moya 2.4.0's podspec fails, with an
  authority failure. A plain probe of the same redirect chain succeeds. The
  failure report now traces cratectl's own fetch hop by hop (`b97a6e8`) for
  the next CI run.

- **Groups with proxy members.** Conan, Hugging Face, Terraform, RubyGems,
  LuaRocks, Helm, Composer and CRAN groups now accept proxy members, as
  Bazel and Skills groups do.
  - Hosted members alone own names. A proxy member serves only names that
    no hosted member owns, so a public source cannot shadow a private
    package.
  - A namespace owner confines a name to its member. A reviewed group
    serves only what is allowed in the proxy.
  - Each journey uses its stock client where one exists: Conan 2 and
    1.66.0, hf, OpenTofu and HashiCorp Terraform, gem and Bundler,
    luarocks, helm and composer. CRAN was checked over HTTP.
- **Bundler 2.4.** Ubuntu's Bundler 2.4 fetches info files only for gems
  the `versions` index lists. A RubyGems group with proxy members therefore
  merges the proxy's upstream index with its hosted gems. It streams the
  merge, so a 64 MiB index never sits in memory. A pinned Bundler 2.4.20
  resolved through the merged index; without the merge it could not find
  the remote gem.
- **Namespace owners** now also stop the proxy fallback in Conan, Bazel,
  Skills and Hugging Face groups. Each new check failed when its rule was
  removed.
- **HashiCorp Terraform 1.17.2** now runs every Terraform registry journey
  alongside OpenTofu 1.13.9, locally and on Linux CI.
- **Linux CI at `e6ab856`.** Every integration test passed on both Linux
  architectures, each outcome now recorded: 792 on amd64 and 786 on arm64,
  where the Nexus and Vagrant journeys do not run. The race-detector step
  found three races, all in test fixtures or a test-adjusted setting, fixed
  at `c74ca7c`. The secret scan flagged a public Hex.pm header quoted in a
  test, allowlisted exactly at `c7afa01`. The schema contract had missed the
  notification endpoints table (fixed at `9b96602`); a unit test now ties
  the contract and the cold snapshot to the latest migration.
- **Hugging Face.** Groups now exercise namespace owners and group review.
  The proxy serves cached content stale through an upstream outage. The
  pair harness gained a request intercept for this, so a relay shares the
  owned port.
- **Signed RPM metadata.** An administrator publishes a repository's
  OpenPGP key and a detached signature of its current `repomd.xml`; cratectl
  verifies the signature and serves it only while it matches the live
  metadata. dnf5 with `repo_gpgcheck` installed through it.
- **Git LFS locking.** Stock git-lfs creates, lists, verifies and releases
  file locks against a hosted repository (a new tenant table under forced
  RLS; migration 22 now holds 93 tables).
- **Redirected downloads.** A shared delivery helper follows an upstream's
  redirects, at most five hops, only to the upstream or a configured
  download source, with that source's credential and a query only where it
  allows signed queries. Bazel, Skills, Hugging Face, Chef and CocoaPods
  proxies now use it.
- **Public origins.** Proxies are now qualified against the public
  services, each with its stock client and a local denial check:
  - the Bazel Central Registry (Bazel 9.3.3);
  - the Hugging Face Hub (hf), following its resolve-cache and Xet-bridge
    redirects;
  - Chef's Supermarket (Berkshelf), following its object-storage redirects
    and revalidating its 8 MB universe with its ETag;
  - the Puppet Forge (OpenVox), with the proxy choosing each page's limit
    and offset instead of following the Forge's links;
  - the CocoaPods CDN (CocoaPods), caching GitHub git sources as tag
    archives (`pod_git_archives`) and serving podspecs without fetching
    archives;
  - luarocks.org (luarocks). About a third of the rockspecs sampled there
    compute their version. cratectl reads those as constants (literals,
    locals, `..` and `format`) without running Lua; stock luarocks installed
    luassert and say that way. Rockspecs whose identity is not constant are
    refused.
- **LuaRocks binary rocks.** Hosted repositories, proxies and groups serve
  `NAME-VERSION.ARCH.rock`. Without a compiler, stock luarocks installed a
  packed C module rock from each, and search listed its arch.
- **Linux CI at `c74ca7c`.** On amd64, 500 server integration tests passed.
  Five failed because Maven Central answered HTTP 429 to the shared runner
  while their stock Maven and Tycho fetched plugins; CI now resolves those
  plugins through Google's mirror of Central (`bf87674`). arm64 passed all
  798 integration tests, plain and under the race detector.
- **Linux CI at `4a2e8af` is green.** Every job passed (run 50180360869):
  807 integration tests on amd64 and 801 on arm64, each plain and under the
  race detector, plus units, fuzz and the secret scans. The outcomes are in
  `evidence/2026-12-18/linux-ci-4a2e8af-integration.json`. For 232 rows,
  every journey behind their local evidence passed on both architectures,
  and their limits now say so; 131 of them, whose only remaining step was a
  Linux replay, now await a whole qualification campaign at one candidate.
  No row is marked verified from CI alone. Rows with newer local evidence,
  or with journeys that run on one architecture only (Nexus, Vagrant, Helm's
  hosted journey), keep their replay step.
- **Hugging Face branches, tags and cards.** Stock hf creates branches and
  tags, uploads to a branch and downloads by tag. Listings filter by model
  card metadata, and repository info returns the card's data.
- **Signed RPM replicas.** A replica renders RPM metadata with the source's
  publication time, so the source's `repomd.xml` signature verifies there;
  dnf5 with `repo_gpgcheck` installed from the replica.
- **Ansible** (stock ansible-galaxy 2.22.1):
  - Collection signatures: customers publish their key and detached
    `MANIFEST.json` signatures, which cratectl verifies and never makes.
    The client caches a version's detail for a day, so a withdrawn
    signature reaches a client only then or with `--clear-response-cache`.
  - Hosted roles through Galaxy's v1 role API. Archives are uploaded with
    `PUT` and inspected without extraction. The client downloads without its
    token, so each download URL is a ten-minute grant redeemed under current
    policy. Roles replicate, and retention ranks them apart from a
    collection of the same name.
  - Proxies of the public galaxy.ansible.com: listing redirects are followed
    only inside the source and with the proxy's own page query, and
    artifacts through Galaxy's signed content URL and its S3 storage as
    signed-query download sources. A `token` upstream scheme serves Galaxy
    NG and Automation Hub sources.
  - Groups accept proxy members, which serve only collections no hosted
    member owns.
  - The console's real-Chromium suite now creates Ansible proxies, hosted
    repositories with role guidance and groups (23 workflows, 187
    assertions at `734f730`).
- **P2** search, grants and decisions now cover proxies, groups and
  replicas, with stock Tycho.
- **Linux CI from `8fd0834` to `1954aba`** found:
  - The race run on arm64 passed the 45-minute package timeout, and the
    amd64 job used 107 of its 120 minutes. Integration now allows 90
    minutes per package and the job 240 (`4df451f`).
  - The Ansible signature journey assumed the client refetches details;
    it now clears the client's cache (`2f490b2`).
  - 35 test fixtures set the server's public URL after starting it, a race
    with external clients; they now set it first (`2f490b2`).
  - Public CocoaPods CDN fills failed on CI for a few old podspecs, and one
    Fedora mirror metadata fill failed once. Both journeys now report the
    proxy's failed fills with the upstream status and failure class.
- **Pub.** Proxies of the public pub.dev resolve yaml's graph with stock
  dart; archives on separate storage, or redirected there with a signed
  query, are followed only into configured download sources; and Pub
  groups accept proxy members.
- **Helm.** Proxies follow chart archives into configured download sources,
  as GitHub release assets need: stock helm pulled prometheus-node-exporter
  from the prometheus-community repository through a proxy. That exposed a
  cache-policy defect: an `Expires` header in the past overrode a current
  `max-age`, which RFC 9111 forbids, so a CDN-served index was stale on
  arrival. `max-age` now takes precedence for every proxy.
- **Puppet** groups accept proxy members, and their namespace owner keys are
  now `OWNER/` or `OWNER/NAME/`; the documented `v3/files/OWNER-NAME-` keys
  could never be configured.
- **Groups refuse unusable proxy members.** APT, APK, Chef, CocoaPods, Hex,
  Nix, OPKG, RPM, Swift and Vagrant groups read hosted members only, yet
  accepted a proxy member at creation and then failed every request. They
  now refuse one when the group is configured.
- **Quotas** now cover proxy caches: a fill past the quota answers 507 and
  caches nothing. Administrators set and remove quotas in the console.
- **Console views.** The real-Chromium console suite (23 workflows, 196
  assertions at `ee99640`) now covers:
  - repository labels, owners, archive state, templates and path selectors,
    and artifact properties;
  - search across every repository the credential can read, by path,
    digest or property;
  - releases: stages, recording, approval (the creator is refused),
    promotion, a stage's current release and rollback;
  - builds, and the dependency graph of a digest to a chosen depth.
- **Grants and path selectors combine.** Revoking a grant keeps its row with
  both rights cleared, and any grant row decided access alone. A revoked
  grant therefore silently disabled the actor's path selectors, and a read
  grant blocked writing below a writable selector. Access is now the grant
  together with the selectors (`ee99640`).
- **Public CocoaPods CDN on arm64.** The failure report named
  `upstream_authority_failure` for the Moya 2.4.0 podspec. The CDN now
  redirects that path, and the runner's edge sent it outside the admitted
  download sources. The report now shows the CDN's redirect chain
  (`bc6d1c7`).
- **Signed Swift releases** (ADR 0160). Publishers sign with SwiftPM's
  `cms-1.0.0` format; cratectl verifies and never signs. `internal/crypto`
  gained a detached CMS verifier, tested with a stock SwiftPM vector. A
  repository's signature policy names the publisher's roots and can require
  signatures:
  - signed publications are verified over the archive, the metadata and each
    manifest, by one code signing certificate;
  - signatures are served in release metadata and archive headers;
  - every read applies the current roots, and replicas carry the signatures;
  - a proxy with roots verifies signed remote releases, and one without
    refuses them.

  Stock SwiftPM 6.4 validated the signatures through hosted repositories, a
  proxy and replicas (`4acbcdf`).
- **Proxy members** now also serve Swift (`50d21df`), CocoaPods (`374394f`)
  and Chef (`0d3d716`) groups. Hosted members own names first, since a
  proxy's cached copy no longer counts as ownership:
  - CocoaPods groups merge the proxy's shard lines;
  - Chef groups merge the proxy's universe.

  Stock SwiftPM, CocoaPods and Berkshelf built graphs drawn from both kinds
  of member. In each, a namespace owner and the group's review applied to the
  proxy.
- **Conan metadata and signature files** (`b9ef520`). Conan 2 uploads a
  revision's metadata folder with it, including the files a publisher's
  signing plugin writes under `metadata/sign/`; cratectl refused them. They
  are now stored as inert, immutable bytes outside the manifest. Stock Conan
  2.35 with an openssl-based sign plugin installed with verification through
  a hosted repository and a proxy, and another key failed.
- **Conan search and removal.** `conan search` through a proxy now adds the
  remote's own answer for the pattern, cached under the cache policy
  (`9f5e5f6`). `conan remove` withdraws a hosted repository's files through
  the artifact lifecycle, like native OCI deletes: each file is soft-deleted
  and journaled, a hold refuses the removal, and readers are refused
  (`abbf410`, `8cb54e0`).
- **Reverse impact names deployments** (`437f739`). The impact query adds
  the releases whose manifests carry impacted bytes, either an impacted
  artifact or an impacted build's output, with the stages where each is
  current.
- **Flutter** (`7d2a2a7`). Stock Flutter 3.50.3 published a widget package to
  a hosted Pub repository. An application resolved it and the Flutter SDK's
  own hosted dependencies through a group with a pub.dev proxy, analyzed
  cleanly and passed a widget test. Linux CI clones Flutter at the reviewed
  release commit.
- **Linux CI from `2f490b2` to `ac701b1`.** The Ansible signature fix held.
  Three things failed:
  - the public CocoaPods CDN journey, on both architectures;
  - a public ClawHub skill that changed during the run; the journey now
    picks a settled skill;
  - a slow arm64 runner, which passed the 90-minute package limit
    (`d6bcf0f`).

## 2026-12-16 to 2026-12-17 progress

The ledger stands at 409 capabilities implementing, 38 planned and 3
implemented. None is verified, and all of this evidence is local (macOS
ARM64) until Linux CI replays it.

Work since 2026-12-16, each with an ADR and local stock-client evidence:

- Sign-in: OIDC (Dex), SAML 2.0 (Keycloak) and passkeys with MFA
  (Chromium's virtual authenticator).
- Security analysis: govulncheck reachability, a 122-case scanner corpus
  (recall 1.0, precision 0.968), Bandit code analysis and Trivy image scans.
- Operations: a two-node cluster with failover and partitions (RPO 0),
  edge distribution sync and a schema-fingerprint fast path.
- Capacity profiles were measured, and their targets were missed: 68-280
  rps at one million records, and 186 rps at ten million records across
  1,000 tenants.
- Migration from Harbor 2.16.0.
- Formats: Hex (mix), Eclipse p2 (Tycho), Bower (ADR 0151) and VCS release
  tags with stock git (ADR 0152).
- Retention (ADR 0155) now covers most formats, not just OCI:
  - **Units.** Each format says what one version of a package is. A version
    that spans several files retires as a whole: a Python version's
    distributions, a Go module's zip, go.mod and info, a CRAN source with
    its binaries, and a Conan version's revisions.
  - **Tags.** npm dist-tags count as tags, so a policy that protects tags
    keeps every tagged version.
  - **Stock clients.** These could not get retired versions until restore:
    dart, gem, ansible-galaxy, bower, git, OpenTofu, npm, pip, go,
    luarocks, SwiftPM, conan, hf, composer, helm and curl.
  - **Over HTTP only.** CRAN and NuGet were checked over HTTP, without
    their stock clients.
  - **Schedules.** Approved schedules retired Composer and CRAN versions
    without a reviewed run.
  - **Holds.** A held Helm chart survived retention and refused deletion.
  - **Not covered.** Git LFS gets no units, because cratectl cannot see
    which objects the Git repository still references. Maven, Cargo, Conda
    and the OS formats remain without units.
- Purge (ADR 0156): an administrator previews and purges content retired
  at least an hour ago. The purged content keeps its tombstone and answers
  410, and CAS reclamation then removes its bytes. OCI is excluded.
- Nexus migration now copies npm, PyPI and Docker repositories:
  - npm and PyPI through cratectl's own publication APIs, with npm
    dist-tags;
  - Docker images, indexes and attestations into OCI repositories, through
    the registry API Nexus serves under each repository.
  - `--grant ROLE=ACTOR` translates named Nexus roles into repository
    grants, never more broadly, and lists every privilege left
    untranslated.
  - One thousand assets were planned, synced and verified, at 23-28
    assets/s under emulation.
  - Real Nexus 3.70.4 with stock npm, pip and ORAS (ADR 0157).
- Skills repositories (ADR 0158) serve a ClawHub-compatible registry, so
  stock clawhub 0.28.0 publishes, installs, updates, searches, inspects,
  deletes and restores skills. Each version is one deterministic ZIP whose
  `SKILL.md` is read as data and never executed. Hosted, proxy, group,
  replication (pull, push and two installations), retention, grants,
  revocation and tenant isolation pass with that client. The seven Skills
  rows moved from planned to implementing.
- Daemon restarts and interrupted uploads: real cratectld processes were
  killed and restarted with stock clients for Skills, RubyGems, LuaRocks,
  Conan, Ansible, Hugging Face, Pub, Conda, Git LFS, Cargo, OpenTofu and
  SwiftPM.
  - Uploads cut off midway left nothing visible.
  - Concurrent publications of one version had exactly one winner (Conda
    and Cargo).
  - Restarted daemons served the published bytes to the stock clients.
  - The process harness can now serve HTTPS with a loopback-issued
    certificate, for clients that refuse plain HTTP.
- Bazel module versions can be yanked through the journaled `bazel.yanked`
  archive property (ADR 0112). Stock Bazel 9.3.3 refused a yanked version
  unless the build allowed it with `--allow_yanked_versions`.
- Harbor migration translates named project members into grants
  (`--grant`): guests read; developers, maintainers and project
  administrators read and write.
- Verified reads (ADR 0154) skip re-hashing unchanged local objects, and
  schema fingerprints moved to PL/pgSQL.
- Two installations: the replication harness can put the replica on a
  second installation, with its own server, database, object store and
  address. Twenty format journeys and the federation-conflict journey pass
  that way with their stock clients. Release distribution and edge sync
  pass with the destination as a separate installation.
- Replication fixes found by those journeys (ADR 0109 item 9):
  - An OCI index whose digest sorts before its children no longer fails
    the pass.
  - A replicated withdrawal of a child that a live index names no longer
    fails the pass.
- More replication coverage: a scheduled Maven pass consumed by stock
  Maven, CRAN binary channels downloaded by stock R, and OCI referrers
  found with oras discover.
- Authorization: credential revocation seen by stock composer, micromamba
  and R; restricted grants with stock helm; Composer group member grants.
- Linux CI (amd64, 7a51587) reached integration with four failures, now
  repaired: LDAP tool paths, a LuaRocks repack timing check, Harbor env file
  permissions and a Terraform proxy freshness window.
  - The arm64 job now records the Nexus and Vagrant journeys as not run.
    Neither vendor ships for arm64 Linux, and both crash under QEMU.

- Public upstreams: proxies now pass against public origins with stock
  clients, and a local denial stops each client until it is lifted.
  - **Debian.** apt 3.0.4 against the Debian trixie archive. Package
    inspection now reads xz and zstd control members, using
    `github.com/ulikunitz/xz` v0.5.18, whose memory grows only with output.
  - **Fedora.** dnf5 against Fedora 43 Everything.
  - **Eclipse (ADR 0149).** Tycho 5.0.4 against the 4.38 update site. The
    p2 proxy follows composite children and reads xz indexes. It serves its
    own artifact index without Eclipse's mirror list, so no download goes
    around cratectl. Groups accept proxy members.
  - **Hex (ADR 0145).** mix with Hex 2.8.0 against repo.hex.pm, with
    Hex.pm's key pinned and OAuth exchange off. The operator guide's
    command lacked `--no-oauth-exchange`, which would have sent the reader
    token to hex.pm. The proxy also relays Hex.pm's key lists and signed
    freshness for hex_core clients. Hex 2.8's own key-list verification
    needs unauthenticated reads, the owner decision pending for editor
    galleries.
- The Hex journeys run over TLS with a locally issued chain, because Erlang
  refuses a self-signed leaf. mix refuses the server without the CA.
- The CocoaPods journeys passed natively on a macOS 15 arm64 CI runner
  (`cocoapods-macos.yml`, run 50108079254).
- The candidate assurance workflow had failed since it was added: cosign
  could not open a relatively named archive. Its tools now get absolute
  paths.

- Notifications (ADR 0159): tenant administrators configure webhook
  endpoints. An emergency access grant records a delivery to each one in
  the same transaction. A worker posts it with a delivery key and retries
  failures. The grant is refused if the tenant's queue cannot take the
  deliveries.
- SCIM provisioning credentials (ADR 0123) reach `/scim/v2` alone, and
  every other API and registry path refuses them.
- Stock Conan 1.66.0, with revisions enabled, publishes and installs.
  cratectl recomputes Conan 1 package IDs from `conaninfo.txt`.
- The Skills proxy serves the public clawhub.ai registry.
- Malicious-package detection was measured against the OpenSSF feed in
  osv.dev's PyPI and npm archives. All 100 sampled records per ecosystem
  were detected.
- The Linux candidate assurance workflow passed on x64 and arm64 runners,
  with byte-identical archives from both.
- Integration runs now print each test's outcome, so Linux CI evidence can
  be recorded per test.

A 24-hour soak is running at `8cb9ac7`. After 13 hours it has taken 783
samples with no errors. A first attempt ran 9.2 hours with no errors before
it was interrupted.

The 38 planned capabilities wait on owner inputs recorded in
`docs/qualification/remaining.json`:

- **Editor extensions and JetBrains plugins.** These galleries send no
  credentials, and cratectl authenticates every read. They wait on a
  decision about anonymous or proxy-injected read access.
- **Agent plugins, NVIDIA NIM and ML repositories.** JFrog's current pages
  now document these formats. Each waits on owner confirmation because of
  its client:
  - Claude Code refuses agent-driven plugin installs;
  - NIM needs an NVIDIA Personal Key;
  - FrogML targets the Artifactory API.
- **Skills** proceeds on JFrog's documented ClawHub-compatible definition
  unless the owner says otherwise.
- Licensed comparator systems.
- Windows hosts.

Linux CI at `e904b6b` reached integration on amd64 and failed two
journeys. The console session test still listed the adapters as they were
before Skills. The Harbor client's files were readable by others under CI's
umask. Both are repaired at `973d5c0`. The NuGet replica journey passed.

Earlier fixes, already pushed:

- The bootstrap uses absolute gem homes.
- The pinned Harbor installer, stock bower and Playwright's Chromium are
  installed before integration.
- etree was upgraded past GO-2026-6817.
- An exact allowlist entry covers a prose false positive in the secret scan.
- The sbt bootstrap falls back to Central's verbatim mirror after repeated
  HTTP 429s.

## Git LFS downloads and recovery

At `0f0836c`, stock Git and Git LFS cloned through an ordered group with
one hosted object and one remote object. Only the missing object reached
the remote. Review, denial, deletion, member access and revocation applied
on download. The normal and race suites passed on macOS ARM64. Chromium
passed 185 checks across 23 workflows without skips or flaky results.
[Stock-client evidence](evidence/2026-12-15/git-lfs-group-0f0836c-stock-git-lfs-local.json)
and [console evidence](evidence/2026-12-15/console-43b491086a.json).

The `60e7fd8` recovery test stopped the `0f0836c` daemon halfway through a
proxy download. The incomplete object stayed unavailable. After lease
expiry, the original action recovered the exact bytes. After another
restart, stock Git LFS read the object while the remote was offline.
[Daemon recovery evidence](evidence/2026-12-15/git-lfs-group-60e7fd8-daemon-recovery.json).

The Linux integration and race steps passed on both architectures at the
LuaRocks group, LuaRocks proxy, Git LFS proxy and Git LFS group commits.
Two later steps failed at `3371003` on amd64 in durable jobs and SBT2.
Both SBT2 jobs passed at `0f0836c`. Maven Central then returned HTTP 429 on
amd64 before durable jobs, and the Go scan reported required patches.
Two macOS jobs were cancelled. [CI observations](evidence/2026-12-15/linux-luarocks-git-lfs.json).

`83a1b05` pins Go 1.27.5 and golang.org/x/net v0.64.0. The module graphs
verified in core, MCP and Terraform. The new native campaign needs review.

## Repository replication

Schema 21 is whole-campaign accepted at `9601b37` and is now the upgrade
baseline; migration 22 adds forced-RLS replication state, origins and
conflicts (ADR 0109). A hosted generic or Maven repository serves a
policy-filtered replication feed. A hosted repository with a replication
setting is a read-only replica that an administrator reconciles in bounded,
leased, resumable runs.

At `7aa047d`, stock curl 8.7.1 published to one tenant and read every file
from a replica in another tenant with the source's exact bytes. Runs
resumed from committed cursors, forged and disordered source responses
copied nothing, and a second pass changed nothing. Source denial reached
mirror and retain replicas; deletion and restore reached mirror replicas,
while retain replicas kept deleted copies. A replica kept an
administrator's deletion and recorded, rather than overwrote, a path
holding other bytes. Loops, revoked source credentials, concurrent runs and
non-administrators failed closed. Sixteen mutations failed the tests with
no survivors; the race run was clean. Scheduled passes, push replication,
two-installation and Linux replay and stock Maven replication remain.
[Replication evidence](evidence/2026-12-15/replication-pull-7aa047d-stock-curl-local.json)

At `8473053`, stock Maven 3.10.0 deployed a library and a dependent
application to the source and resolved both transitively from the replica
with strict checksums and exact bytes; a source denial failed a fresh
resolution. [Maven replication evidence](evidence/2026-12-15/replication-maven-8473053-stock-maven-local.json)

At `9891215`, scheduled passes run in the worker as the administrator who
enabled them and stop when that credential is revoked. Git LFS joined
generic and Maven: stock git-lfs cloned through a replica with the exact
objects, the replica refused uploads, and a source denial failed a later
clone. [Git LFS replication and schedule evidence](evidence/2026-12-15/replication-gitlfs-schedules-9891215-local.json)

At `b741ca9`, LuaRocks, Helm and RubyGems joined: stock LuaRocks 3.13.0,
Helm v4.2.2 and gem 4.1.0 installed or pulled replicated content with
exact bytes, replicas refused publication, and source denials failed later
installs. [Format replication evidence](evidence/2026-12-15/replication-formats-b741ca9-local.json)

At `5137c87`, Ansible, Pub and Terraform modules joined: stock ansible-galaxy,
Dart 3.14.2 and OpenTofu 1.12.6 consumed replicated content, replicas
refused publication, and source denials failed later installs.
[Format replication evidence](evidence/2026-12-15/replication-formats-5137c87-local.json)

At `99cd1b0`, Conan joined: stock Conan 2.35.0 installed a replicated graph,
the replica refused uploads, and a source denial failed a later install.
[Conan replication evidence](evidence/2026-12-15/replication-conan-99cd1b0-stock-conan-local.json)

At `9cfe1b4`, push replication works: a source pushes its feed page by page
to a push replica, which verifies uploaded bytes and advances only when it
holds every entry. Stock curl read the exact bytes, a second push sent
nothing, and a pushed denial withdrew a path.
[Push replication evidence](evidence/2026-12-15/replication-push-9cfe1b4-local.json)

At `74c5b2b`, Swift joined: stock SwiftPM resolved, built and ran an
application against a replica, which refused publication; a source denial
failed a later resolution. [Swift replication evidence](evidence/2026-12-15/replication-swift-74c5b2b-stock-swiftpm-local.json)

At `fd866ce`, Hugging Face joined, and replicas keep each entry's source
publication time, which Hugging Face branch resolution depends on. Stock
hf 2.5.0 downloaded a replicated model with exact bytes, the replica
refused uploads, and a source denial moved its branch back.
[Hugging Face replication evidence](evidence/2026-12-15/replication-huggingface-fd866ce-stock-hf-local.json)

At `9b1af08`, upstream connections can trust a private CA bundle
(`--upstream-ca-file`), and Cargo joined: stock cargo 1.100.0 fetched a
replicated graph over HTTPS with exact bytes, the replica refused
publication, and a source denial failed a later fetch. All 16
replication tests passed together. [Cargo replication evidence](evidence/2026-12-15/replication-cargo-9b1af08-stock-cargo-local.json)

At `690fd7b`, Conda joined: stock micromamba 2.9.0 searched and downloaded
a replicated graph with exact bytes, the replica refused publication, and a
source denial removed the dependency from its index.
[Conda replication evidence](evidence/2026-12-15/replication-conda-690fd7b-stock-micromamba-local.json)

At `12ede83`, npm joined by pull: replicas carry dist-tags as side state.
Stock npm 11.16.0 installed a replicated package, tag additions and
removals reached the replica, and a source denial failed a later install.
[npm replication evidence](evidence/2026-12-15/replication-npm-12ede83-stock-npm-local.json)

At `6939b28`, PyPI joined with yank state carried per entry: stock pip
installed from a replica honouring a source yank, unyanking reached the
replica, and a source denial failed a later install.
[PyPI replication evidence](evidence/2026-12-15/replication-pypi-6939b28-stock-pip-local.json)

At `2a18729`, OCI joined by pull: replicas re-parse each manifest and carry
tags as side state. Stock ORAS 1.3.6 pulled a replicated artifact by both
tags with exact bytes, the replica refused pushes, and a source denial
failed a later pull. All 20 replication tests passed.
[OCI replication evidence](evidence/2026-12-15/replication-oci-2a18729-stock-oras-local.json)

At `d13f3eb`, Composer joined: replicas rebuild package metadata from the
verified archives. Stock Composer 2.11.4 installed a replicated graph over
HTTPS, the replica refused uploads and a mismatched archive, and a source
denial failed a fresh install. All 21 replication tests passed.
[Composer replication evidence](evidence/2026-12-15/replication-composer-d13f3eb-stock-composer-local.json)

At `d3955e1`, Go modules joined: replicas repeat the ZIP and info checks
and withdraw whole bundles. The stock go command built and ran a program
through the replica, the replica refused uploads, a mismatched go.mod and a
non-canonical info, and a source denial failed a fresh build. All 22
replication tests passed.
[Go replication evidence](evidence/2026-12-15/replication-go-d3955e1-stock-go-local.json)

At `481ed2d`, NuGet joined: replicas rebuild each package's catalog and
carry listing state. Stock dotnet restored a replicated graph with exact
bytes, a source unlisting reached the replica, the replica refused pushes,
unlisting and a mismatched package, and a source denial failed a fresh
restore. All 23 replication tests passed.
[NuGet replication evidence](evidence/2026-12-15/replication-nuget-481ed2d-stock-dotnet-local.json)

At `1d8ef4a`, CRAN joined: replicas re-inspect each archive. The pinned
stock R 4.6.2 listed a replica and downloaded the graph with exact bytes, the
replica refused uploads and a mismatched archive, and a source denial failed a
fresh download. All 24 replication tests passed.
[CRAN replication evidence](evidence/2026-12-15/replication-cran-1d8ef4a-stock-r-local.json)

At `bf290c8`, push replication carries npm dist-tags and OCI tags in
ordered pages after a complete entry pass, each page pruning only its own
key range. Stock npm and stock ORAS read the pushed tags from a push replica,
and a tag removed at the source was removed by the next push.
[Tag push evidence](evidence/2026-12-15/replication-push-tags-bf290c8-stock-npm-oras-local.json)

At `de51d3f`, hosted Go versions can be retired and restored. The stock go
command lost a retired version from its list and downloads and got it back
with identical bytes after restoration; republishing a retired version, which
had replayed its original upload, is now refused.
[Go lifecycle evidence](evidence/2026-12-15/go-lifecycle-de51d3f-stock-go-local.json)

At `76a1104`, replication conflicts need an administrator's decision: keep
or adopt against the recorded digests, journaled, with no last-writer-wins.
A re-homed replica and a push replica fed by two sources kept their copies
until adoption replaced them with verified source bytes. Replica chains
record every hop and refuse cycles before applying a page.
[Conflict evidence](evidence/2026-12-15/replication-conflicts-76a1104-local.json) and
[loop evidence](evidence/2026-12-15/replication-loops-5885006-local.json)

At `08db55a`, Hugging Face repositories can be proxied (ADR 0110): stock hf
downloaded a model through a proxy of another tenant's hosted Hub with exact
bytes, followed a new upstream commit, kept an earlier commit by ID, and was
refused denied weights.
[Hugging Face proxy evidence](evidence/2026-12-15/huggingface-proxy-08db55a-stock-hf-local.json)

At `b08f9bc`, Hugging Face groups serve each repository whole from its owning
member (ADR 0111); stock hf never received a lower member's bytes.
[Hugging Face group evidence](evidence/2026-12-15/huggingface-group-b08f9bc-stock-hf-local.json)

At `b8dd220`, Bazel module registries are hosted (ADR 0112): stock Bazel 9.3.3
resolved a module from cratectl ahead of the Bazel Central Registry, verified
its archive and built against it; a denial made a fresh build fail.
[Bazel evidence](evidence/2026-12-15/bazel-hosted-b8dd220-stock-bazel-local.json)
Bazel registries also have authorization, search, lifecycle, replication and
groups (ADR 0113) with stock Bazel evidence.
[Bazel group evidence](evidence/2026-12-15/bazel-group-1750fd5-stock-bazel-local.json)

At `3bc89d7`, Puppet module repositories are hosted (ADR 0115): stock OpenVox
puppet module install resolved a dependency and installed both modules with
exact files; a denial of the dependency failed a fresh install.
[Puppet evidence](evidence/2026-12-15/puppet-hosted-3bc89d7-stock-openvox-local.json)
Puppet repositories also have authorization, search, lifecycle, replication,
groups (ADR 0116) and proxies (ADR 0117) with stock OpenVox evidence.
[Puppet proxy evidence](evidence/2026-12-15/puppet-proxy-c64588e-stock-openvox-local.json)

At `e2a2924`, Chef cookbook repositories are hosted (ADR 0118): stock
Berkshelf resolved a dependency and vendored both cookbooks with exact files.
[Chef evidence](evidence/2026-12-15/chef-hosted-e2a2924-stock-berkshelf-local.json)
Chef repositories also have authorization, search, lifecycle, replication and
groups (ADR 0119).

At `b3842e4`, operators can set repository quotas: writes past them answer 507
and store nothing, and concurrent writes cannot overshoot together.
[Quota evidence](evidence/2026-12-16/store-quotas-b3842e4-local.json)

At `ef4a6b9`, repositories carry labels, artifacts carry properties, tenant
search spans every readable repository, owners manage delegated repositories,
and process metrics export over OpenTelemetry.
[Ownership evidence](evidence/2026-12-16/repo-ownership-ef4a6b9-curl-local.json)

At `0e41824`, hosted repositories can be archived, path selectors scope
restricted access, templates create repositories, and releases move exact,
approved bytes through ordered stages with monitoring and rollback.
[Release promotion evidence](evidence/2026-12-16/release-promotion-0e41824-curl-local.json)

At `2c175a9`, builds record exact outputs and dependencies with a
reverse-impact graph, release evidence verifies offline against a signed
journal checkpoint, and CI workload tokens exchange for short-lived
attributed credentials.
[Workload identity evidence](evidence/2026-12-16/release-ci-identities-2c175a9-openssl-curl-local.json)

At `51896a0`, hosted OCI repositories can require cosign signatures,
SLSA and in-toto attestations and Notation signatures verified offline under
customer keys and roots before readers pull images.
[Notation evidence](evidence/2026-12-16/release-notation-51896a0-notation-local.json)

At `8279037`, SBOMs attach to artifact bytes and an out-of-process scan
agent evaluates them against signed offline intelligence, with license
policy, waivers, VEX and rescans driving digest-bound decisions.
[Intake assessment evidence](evidence/2026-12-16/sec-vulnerabilities-8279037-osv-agent-local.json)

At `b6ea5af`, CocoaPods hosted, group, proxy and replica repositories serve
stock `pod install`, and `cratectl migrate-nexus` plans, checkpoints,
verifies, cuts over and rolls back migrations from a real Nexus Repository.
[Nexus migration evidence](evidence/2026-12-16/migrate-nexus-b6ea5af-nexus-local.json)

At `fd5c562`, directory (LDAP) and emergency sign-in are available, and
releases distribute as signed, resumable bundles with receipts, rollout
waves and withdrawal.
[Distribution evidence](evidence/2026-12-16/dist-signed-bundles-fd5c562-curl-openssl-cli-local.json)

A cache cleanup on 2026-12-15 removed about 71 GB of finished-run databases
and temporary directories. It also removed the pinned local micromamba
2.9.0 binary; it was downloaded again, matched its pinned SHA-256, and the
five local Conda proxy tests it serves passed again.

## Current Conda proxy checkpoint

`edf65b2` passed both original Linux x64 and ARM64 stock micromamba 2.9.0
proxy jobs normally and under the Go race detector with PostgreSQL 16.16.
The source test covers exact legacy and modern archives, basic review,
current denial, catalog replacement, fresh cached replay after a new server
instance, and eight concurrent direct readers sharing one origin fetch. Job
metadata confirms the steps; no structured report or independent raw-log
comparison was available. [Native checkpoint](evidence/2026-12-01/github-edf65b2-conda-proxy-native.json)

`92e2c78` passed both original Linux stock-client normal/race jobs for two
tenants using the same repository name and coordinate but separate upstream
credentials and exact archive bytes. Both runners selected `linux-64`
packages and used download-only. Job metadata confirms the steps without an
independent raw-log comparison.
[Native tenant checkpoint](evidence/2026-12-01/github-92e2c78-conda-proxy-tenant-native.json)

`2ccfca9` also passed a local macOS ARM64 stock-client normal/race replay of
repository read-grant admission and revocation over the cached proxy graph.
The revoked reader could no longer read metadata or bytes; the administrator
still read the exact archive. Native Linux replay and operator grant workflow
remain open. [Grant checkpoint](evidence/2026-12-01/conda-2ccfca9-reader-grant-local.json)

`42cfd2f` passed local macOS ARM64 stock-client normal/race tests selecting,
downloading and linking a pinned inert `osx-arm64` modern app and `noarch`
dependency through the authenticated proxy. Both installed text payloads
matched their exact fixture bytes.
[Native macOS link checkpoint](evidence/2026-12-01/conda-42cfd2f-native-macos-proxy-local.json)

`28341ed` passed both original Linux x64 and ARM64 stock micromamba normal/race
jobs for the reader-grant and cross-platform `osx-arm64` download branches.
Linux did not perform native macOS linking. The workflow supplied job and
named-step metadata, without independent raw-log comparison.
[Native proxy checkpoint](evidence/2026-12-01/github-28341ed-conda-proxy-native.json)

`ccd6016` passed local macOS ARM64 stock-client normal/race tests with real
PostgreSQL for Conda proxy catalog expiry during an upstream outage. The
retrievals retained an explicit stale window, but snapshot discovery and
cached archive URLs returned `502 upstream_unavailable` without serving old
bytes. Full service process restart, changed-catalog recovery, interrupted
transfer, lifecycle, proxy group members, additional native installs and the
remaining journey are open.
[Expired catalog checkpoint](evidence/2026-12-01/conda-ccd6016-expired-catalog-local.json)

`9872614` passed both original Linux x64 and ARM64 stock micromamba normal/race
jobs for the same fail-closed expired-catalog case. The original job and step
metadata passed; independent raw-log comparison was not available.
[Native expired catalog checkpoint](evidence/2026-12-01/github-9872614-conda-expired-catalog-native.json)

`ba477cb` passed local macOS ARM64 stock-client normal/race tests for recovery
after that expiry. The configured origin returned `304` for both unchanged
catalogs; PostgreSQL restored fresh retrieval authority, kept the same pinned
channel, and stock micromamba downloaded the exact original graph again.
Both original `055ffd8` Linux x64 and ARM64 stock-client normal/race jobs
passed this conditional recovery source. Workflow job and named-step metadata
was available; no independent raw-log comparison was performed. Changed-
catalog Linux replay and broader service-restart fault coverage remain open.
[Conditional recovery checkpoint](evidence/2026-12-01/conda-ba477cb-conditional-recovery-local.json)
[Native conditional recovery checkpoint](evidence/2026-12-01/github-055ffd8-conda-conditional-recovery-native.json)

`e3db6bf` passed local macOS ARM64 stock-client normal/race tests for a
changed upstream after that recovery. Both catalog digests moved to a new
pinned channel; old native and `noarch` channel URLs failed, and fresh stock
micromamba downloaded only the exact replacement graph. Broader interrupted
transfer, lifecycle and proxy group members remain open.
[Changed catalog checkpoint](evidence/2026-12-01/conda-e3db6bf-changed-catalog-local.json)

`c3af8ae` passed local macOS ARM64 normal/race tests with isolated PostgreSQL
16.16 and stock micromamba 2.9.0. Two sequential full `cratectld serve`
processes used the same runtime PostgreSQL and durable blobs with the origin
closed. Each returned the unchanged pinned channel and served the exact
replacement native and `noarch` archives to a fresh client. Both original
`cbebb9f` Linux x64 and ARM64 normal/race jobs passed the same source, including
the changed-catalog and daemon-restart branches. This native observation uses
job and named-step metadata without independent raw-log comparison. Broader
restart/fault cases remain open.
[Full daemon restart checkpoint](evidence/2026-12-01/conda-c3af8ae-daemon-restart-local.json)
[Native full daemon restart checkpoint](evidence/2026-12-01/github-cbebb9f-conda-daemon-restart-native.json)

`b9154a0` passed local macOS ARM64 normal/race tests with isolated PostgreSQL
16.16 and stock micromamba 2.9.0. A client canceled a proxy archive fetch
after the origin sent half its body. PostgreSQL recorded a canceled retrieval;
no archive reference or staged partial blob remained. An authorized forced
retry committed the complete checksum-bound archive in a new generation, and
fresh micromamba downloaded the exact bytes. Both original `c7585f8` Linux
x64 and ARM64 normal/race jobs passed this source. That native observation
uses job and named-step metadata without independent raw-log comparison.
Daemon crash during a fill, resumable range transfer and larger graphs remain
open.
[Interrupted archive checkpoint](evidence/2026-12-01/conda-b9154a0-interrupted-archive-local.json)
[Native interrupted archive checkpoint](evidence/2026-12-01/github-c7585f8-conda-interrupted-archive-native.json)

`a9cca83` passed local macOS ARM64 normal/race tests for two adjacent
authenticated `206` byte ranges after the canceled fill was retried and fully
verified. Their bodies reconstructed the exact archive without another origin
fetch. The pinned stock micromamba download still passed separately. Native
client resume after a canceled downstream transfer, daemon crash mid-fill,
larger graphs remain open. Both original `8d5a568` Linux x64 and ARM64
normal/race jobs passed the same source. This native observation uses job and
named-step metadata without independent raw-log comparison.
[Range reconstruction checkpoint](evidence/2026-12-01/conda-a9cca83-range-resume-local.json)
[Native range reconstruction checkpoint](evidence/2026-12-01/github-8d5a568-conda-range-native.json)

`aa6174e` passed local macOS ARM64 normal/race tests with isolated PostgreSQL
16.16 and stock micromamba 2.9.0. A real downstream HTTP client received
half of the verified cached archive, closed the connection, then resumed
from that offset with an authenticated `206` request. The joined bytes matched
the original checksum and caused no new origin archive fetch. Stock micromamba
downloaded the archive separately; its own interrupted-download resume
remains unverified. Both original `ef3c496` Linux x64 and ARM64 normal/race
jobs passed the same source. This native observation uses job and named-step
metadata without independent raw-log comparison.
[Downstream cancellation checkpoint](evidence/2026-12-01/conda-aa6174e-downstream-resume-local.json)
[Native downstream cancellation checkpoint](evidence/2026-12-01/github-ef3c496-conda-downstream-resume-native.json)

`88dd4ce` passed both original Linux x64 and ARM64 Conda proxy jobs with
PostgreSQL 16.16 and pinned stock micromamba 2.9.0. Each normal and race
phase exported a bounded report proving the two exact selected tests ran and
passed. Both reports independently matched ten candidate source hashes and
the clean native daemon build. Raw Go output stayed on the disposable runner;
stock micromamba transfer resume, proxy group members and larger graphs remain
open.
[Structured native Conda proxy reports](evidence/2026-12-01/github-88dd4ce-conda-proxy-structured-native.json)

`b267727` moved the final pinned Conda proxy channel and archive check into
one PostgreSQL read transaction. A cached archive still passes with both
current catalogs; a mismatched `noarch` catalog digest is rejected. The full
local macOS ARM64 stock micromamba 2.9.0 integration passed normally and under
the race detector with PostgreSQL 16.16. Both original Linux x64 and ARM64
jobs passed the two selected tests in normal and race phases. Each bounded
native report independently matched the exact candidate and ten source hashes;
raw Go output stayed on the runners. Proxy group members, native client
interrupted-download resume and broader workloads remain open.
[Local atomic channel checkpoint](evidence/2026-12-02/conda-b267727-atomic-channel-local.json)
[Native atomic channel checkpoint](evidence/2026-12-02/github-b267727-conda-atomic-channel-native.json)

`407d37e` passed a local macOS ARM64 normal/race replay with PostgreSQL 16.16
and stock micromamba 2.9.0 in which cratectl dropped a cached archive
response after half its bytes. Micromamba retried with a full `GET` (it sent no
`Range` header) and cached the exact SHA-256-bound archive; the origin saw no
extra fetch. This proves stock retry, not micromamba partial-byte resume.
Native Linux replay, daemon crash mid-fill and proxy group members remain open.
[Stock retry checkpoint](evidence/2026-12-03/conda-407d37e-stock-retry-local.json)

`2faf0c1` lets an ordered Conda group include proxy members. Such a group
serves only a pinned platform channel (`snapshot.json?subdir=PLATFORM`), so
package ownership is decided over that platform and `noarch` together; other
views return `409 conda_group_platform_channel`. Local macOS ARM64
normal/race tests with PostgreSQL 16.16 passed all seven Conda integration
tests. Stock micromamba 2.9.0 installed a hosted `noarch` package whose native
dependency came from the proxy member through one group channel, with a single
upstream archive fetch. The test also covered review gating, hosted shadowing
with a post-hash fence, explicit proxy ownership, denial and grant revocation.
The full store package had the same 23 tenant-fixture failures on this
candidate and its parent under the focused runner; they are not counted as
passes. Native Linux replay remains open.
[Proxy group checkpoint](evidence/2026-12-03/conda-2faf0c1-proxy-group-local.json)

`eb1dce1` passed a local macOS ARM64 normal/race full-process crash replay
with PostgreSQL 16.16. A real `cratectld` was killed after staging 148 of 296
upstream archive bytes. PostgreSQL kept only the dead process's fetching lease
and published no reference. After the lease expired, a restarted daemon fetched
the complete archive in a new retrieval generation and served the exact bytes
to HTTP and stock micromamba 2.9.0. The partial staging file is not reclaimed
automatically; storage inventory reports it. Native Linux replay and other
crash points remain open.
[Daemon crash checkpoint](evidence/2026-12-03/conda-eb1dce1-daemon-crash-mid-fill-local.json)

`c1e998e` extended that replay to a crash after 217 bytes of the native
catalog. Catalogs are buffered in memory, so nothing was staged or published.
After the dead lease expired, a restart refetched only that catalog, pinned it
and served the exact archive to stock micromamba. All nine Conda integration
tests passed normally and under race. Reference-checked reclamation of
abandoned staging files is now a recorded open design item.
[Catalog crash checkpoint](evidence/2026-12-03/conda-c1e998e-daemon-crash-mid-catalog-local.json)

ADR 0076 (`d21fe3a`) proposes identity-based reclamation of abandoned staging
files. `ac96f27` implements its first prerequisite: before a repair worker keeps
corrupt bytes, it commits a fresh private backup name to the job, and only then
links the file under that name. A rolled-back installation commit left a backup
that the job still named, with the exact corrupt bytes. Job views did not show
the name. The repair tests pass under real PostgreSQL and race. Removing the
reservation makes the new test fail. Reclamation itself is not implemented.
[Backup reservation checkpoint](evidence/2026-12-03/repair-ac96f27-backup-reservation-local.json)

The full local `internal/server` integration package at `fa5c702` does not pass
on macOS: 256 passed, 4 failed and none skipped. Three failures are tests that
require native Linux. The fourth is a load-sensitive contender wait in expired
Go proof refresh, which passed in isolation. That fix is recorded as open work.
[Server integration run](evidence/2026-12-03/server-fa5c702-integration-local.json)

`101c15d` fixes that wait. A contender now joins a live, renewed retrieval lease
for up to one `--proxy-lease` period instead of 40 fixed polls. Tenant fetch
saturation on another path still refuses after about two seconds. A new test
stalls the origin for 3.5 seconds; it fails with the old wait and passes with
the new one. The full local server package then had 259 passes, no skips and
only the three Linux-only failures.
[Live lease wait checkpoint](evidence/2026-12-03/proxy-101c15d-live-lease-wait-local.json)

`5f831ce` implements ADR 0076 reclamation of abandoned local staging files.
An administrator previews the files a completed inventory observed. A file
qualifies only if it has a generated name, is older than 24 hours 5 minutes, and
no repair job references it. Repair jobs created before `ac96f27` must be
acknowledged by ID. Applying the exact preview queues an integrity job. Per
file, it rechecks repair references, commits removal intent, removes the file
only if its identity, size and time still match, and journals a tombstone. Real
PostgreSQL tests (three runs and race) kept recorded repair files, a recent
file, a rewritten file and a later-referenced file, and recovered a worker lost
after an unlink. Four mutations of the safety checks each failed a test. The
store package passed in full; the server package had only the three Linux-only
failures. REPO.GC moves to implementing for this subset only.
[Staging reclamation checkpoint](evidence/2026-12-03/staging-reclaim-5f831ce-local.json)

`a2d9d68` runs the same flow across real processes. A `cratectld` killed
mid-fill left a half-body staging file. The stock `cratectl` CLI inventoried,
previewed and applied against a restarted `cratectld`. A separate
`cratectld worker` removed exactly that file and journalled the tombstone.
[Process checkpoint](evidence/2026-12-03/staging-reclaim-a2d9d68-process-local.json)

The console workflow for staging reclamation (b648e47) passed a clean real
Chromium run against owned PostgreSQL and a separate worker. An operator
previewed two aged files and saw the recent one excluded. One previewed file
was rewritten after the preview, then the first admission response was lost
and replayed with the same key and body. The worker removed only the unchanged
file, and job detail showed both outcomes. Axe found no violations in four
states. Only this selected workflow ran; the full console suite did not.
[Console checkpoint](evidence/2026-12-03/staging-reclaim-b648e47-console-local.json)

`146f0bc` implements ADR 0077 reclamation of unreferenced CAS objects. Every
`Put` now renames a fresh verified inode over an existing object. Migration 20
records each reclamation under forced RLS. A trigger on every digest-bearing
column takes a shared per-tenant lock and fails a reference insert with 40001
if its transaction began before the digest was reclaimed. An administrator
previews aged, hash-verified, unreferenced objects from a completed inventory
and applies the exact preview. The worker rechecks references under the
exclusive lock, records intent, quarantines the object, and unlinks it only if
its inode still matches the inventory. Real PostgreSQL tests kept referenced,
recent, re-stored and later-published objects, and refused a REPEATABLE READ
writer. A schema test checks that every digest column is fenced. Five
mutations of the safety checks each failed a test. Full store and server runs
before commit failed only on three stale version pins (fixed, then passed) and
the three Linux-only tests. No CLI or killed-process run yet.
[CAS reclamation checkpoint](evidence/2026-12-03/cas-reclaim-146f0bc-local.json)

The full console suite then failed twice. At `6b1dce8` the staging inventory
wait was too short. At `146f0bc` the reclamation specs looked for their job
only on the first jobs page, and 21 serial workflows outgrew the 600 second
owned bound. `3f203db` pages to the job and runs the suite in two bounded
batches; all 21 workflows then passed from clean binaries.
[Full console run](evidence/2026-12-03/console-5fae5ead50.json)

`b74223d` runs CAS reclamation across real processes. A Maven snapshot
redeployed through `cratectld` left the replaced bytes unreferenced. The stock
`cratectl` CLI inventoried, previewed and applied. The admitting daemon was
killed and restarted, and the replayed apply returned the original admission.
A separate `cratectld worker` removed only the replaced bytes. The current
snapshot still downloaded, and the reclaimed bytes published again. The full
store package passed at this commit; the server package had only the three
Linux-only failures. `5eeee0f` adds worker-loss resume after removal intent.
One race run failed when the owned PostgreSQL returned an interrupted system
call on a file open; the server failed closed, and the gate then passed.
[CAS process checkpoint](evidence/2026-12-03/cas-reclaim-b74223d-process-local.json)

`324c4dd` implements ADR 0078. Staging reclamation now also removes legacy
`uploads/` files, written by the pre-parts upload protocol, that no session can
still import. A file is kept while its session is active, unexpired, has
acknowledged bytes and has not moved to parts. The worker locks the session row
and rechecks before recording intent. Real PostgreSQL tests (three runs and
race) removed files of expired, cancelled, moved, empty and sessionless
uploads. They kept a needed file and a forcibly revived one, and the kept
session then finished. Three mutations each failed the test. The staging
console workflow still passed. No CLI or console journey covers a legacy file
yet.
[Legacy upload checkpoint](evidence/2026-12-03/legacy-upload-reclaim-324c4dd-local.json)

`1bb009b` implements ADR 0079 and repairs DEFECT.0200. A process test restored
the metadata database from a real PostgreSQL clone taken before a publish. The
stock CLI preview then offered the bytes published after the backup for
removal. The worker now records the tenant's newest journal event, with its
chained hash and time, in tenant storage. Preview, admission and each worker
step exclude objects a restore may have lost references to, and the worker
records a divergence permanently. After the repair, only the older orphan was
removed; both published objects were kept. A second test diverged the journal
after admission, and the worker retained the admitted object. Both tests ran
twice and under race, five mutations each failed a test, and the CAS and
staging console workflows passed from clean binaries. The store package passed;
the server package had only the three Linux-only failures. References lost
within about a second of their commit, or while no worker ran, are not
detected.
[Restore fence checkpoint](evidence/2026-12-03/cas-restore-1bb009b-local.json)

`f54ec45` covers legacy upload reclamation end to end. Two OCI upload
sessions were begun through a real `cratectld` and given legacy prefixes; one
was expired. The stock `cratectl` CLI inventoried, previewed and applied, and a
separate worker removed only the expired session's file. The kept session then
finished through the OCI upload protocol, and the blob downloaded exactly. The
staging console workflow now also removes and reports a sessionless legacy
file. Tests ran twice and under race; one mutation failed the process test.
[Legacy upload journeys](evidence/2026-12-03/legacy-upload-reclaim-f54ec45-process-console-local.json)

Purging retired tombstones, so their bytes become reclaimable, needs a
terminal purged lifecycle state: schema migration 21. Migrations are appended
only after the previous schema is whole-campaign qualified. Schema 20 needs a
GitHub CI campaign, which needs push authority.

`1a85e75` implements generic search (FMT.GENERIC.SEARCH, now implementing).
The artifact listing API answers on generic and Maven groups: each matching
path lists the reference the group's pull order serves from local state, and
a stale preferred proxy omits the path rather than listing a lower member.
Stock curl against a real `cratectld` searched two versions and a dependency
across hosted, cached proxy and both group orders, and a second tenant saw
only its own bytes. Two mutations each failed the test. The full 21-workflow
console suite passed. The store package passed; the server package had only
the three Linux-only failures.
[Generic search checkpoint](evidence/2026-12-03/generic-search-1a85e75-curl-local.json)

`b05a7b3` adds hosted Helm HTTP chart repositories (FMT.HELM-HTTP hosted,
search, authorization and lifecycle now implementing; ADR 0080). Stock Helm
4.2.2 packaged a chart against a dependency served by cratectl, searched,
pulled exact bytes and built an umbrella chart. Review, denial, delete and
restore, restart, revocation, an interrupted upload, six concurrent uploads and
an equal coordinate in another tenant behaved as required. Two index mutations
each failed the test. Store integration passed; the server package passed apart
from the three Linux-only tests (2da4e74). The full console suite passed 22
workflows at 8e55be9 after DEFECT.0201 widened the retention wait. CI now admits
schema 20 and upgrades from every baseline 2–19 (ec4bc15). `main` is pushed.
[Helm HTTP checkpoint](evidence/2026-12-03/helm-http-b05a7b3-stock-helm-local.json)

`cc64535` adds Helm HTTP groups over ordered hosted members (FMT.HELM-HTTP.GROUP
implementing). Each chart name belongs to its namespace owner or first holding
member, and group locators pin the owner's digest. Stock Helm pulled exact
bytes and resolved a dependency through the group. A denied owner release did
not fall through, and a restricted member stayed hidden until granted. Two
mutations each failed the test. The test passed twice, and passed again under
the race detector. Store integration passed (266). The server package passed
272, with only the three Linux-only failures. The Helm console journey passed.
The full console suite failed one source-configuration step (DEFECT.0202).
[Helm HTTP group checkpoint](evidence/2026-12-03/helm-http-group-cc64535-stock-helm-local.json)

`63ee8dc` adds Helm HTTP proxies (FMT.HELM-HTTP.PROXY implementing; ADR 0081).
An upstream index is admitted only for versions with a sha256 digest and an
archive inside the configured source, and served as digest-pinned locators.
Stock Helm searched and pulled exact cached bytes. Changed origin bytes were
refused, and denial, review and another tenant failed closed. An offline origin
plus a restart still served the admitted index and cached archives. Four
mutations each failed the test. Store integration passed 267. Server passed 273,
with only the three Linux-only failures. The Helm console journey passed after
its mode expectation was corrected (a93206a). Main CI failures from the Conda
replay without micromamba and Helm 3's exit status are fixed (16a44ee).
DEFECT.0202 is repaired (309b9cf) and its journey passed at 63ee8dc.
[Helm HTTP proxy checkpoint](evidence/2026-12-03/helm-http-proxy-63ee8dc-stock-helm-local.json)

`f13d489` adds hosted Swift package registries (FMT.SWIFT hosted, search,
authorization and lifecycle implementing; ADR 0082). Stock SwiftPM 6.4
published three releases and resolved, built and ran a two-level registry
graph. Reader publish, changed bytes, signed releases and a manifest without a
tools version were refused. Review, denial, delete/restore and another tenant
failed closed. Four mutations each failed the test. The test passed with
`-count=2` and the race detector. Store integration passed 267. Server passed
274, with only the three Linux-only failures. The full console suite passed
169 checks. Proxy, group, replication, signature verification, Xcode and Linux
replay remain.
[Swift checkpoint](evidence/2026-12-03/swift-f13d489-stock-swiftpm-local.json)

`623190c` adds hosted RubyGems sources (FMT.RUBYGEMS hosted, search,
authorization and lifecycle implementing; ADR 0083). Stock gem 3.0.3 pushed
two versions of a gem and its dependency. Through the dependency API and
generated Marshal gemspecs, it installed, ran and searched them. Stock Bundler
1.17.2 installed and ran them through the compact index. Reader push, changed
bytes, linked members, unexpected YAML object tags and unsafe names were
refused. Denial, gem yank with restore, review and another tenant failed
closed. Four mutations each failed the test. The test passed with `-count=2`
and the race detector. Store integration passed 267. Server passed 275, with
only the three Linux-only failures. The full console suite passed 169 checks.
`make lint` now refuses unformatted Go source. Current RubyGems and Bundler on
Linux, proxy, group and replication remain.
[RubyGems checkpoint](evidence/2026-12-04/rubygems-623190c-stock-gem-bundler-local.json)

`832b056` adds hosted Terraform/OpenTofu module registries (FMT.TERRAFORM
hosted, search, authorization and lifecycle implementing; ADR 0084). Stock
OpenTofu 1.12.6 found the registry through service discovery, then resolved,
installed and applied a module that depends on another registry module. It
fetches archives without credentials, so downloads go through five-minute
sealed grants. Each grant is bound to the issuing credential and exact digest
and is checked again when used. Tampered grants, a revoked credential's grant
and a grant issued before a denial failed closed. So did reader publication,
changed bytes, linked or escaping members, archives without configuration,
review, delete and another tenant. Four mutations each failed the test. The
test passed with `-count=2` and the race detector. Store integration passed
267. Server passed 276, with only the three Linux-only failures. The full
console suite passed 169 checks. Provider registries, Terraform itself, Linux,
proxy, group and replication remain.
[Terraform module checkpoint](evidence/2026-12-04/terraform-modules-832b056-stock-opentofu-local.json)

`d4962d3` repairs DEFECT.0203, found in main CI at `eca758f`. On Linux ARM64,
one event job was in flight at two consecutive graceful worker stops. Each
stop left its lease to expire and each reclaim spent an attempt, so the job
failed unrun. A stopping worker now releases the attempt at once without
charging it; hard process death still counts. Store and in-process worker
regression tests each failed without the release or the budget refund. The
native durable jobs conformance then passed 71 assertions three times in a row
locally. The same CI run's amd64 failure, and 63ee8dc's, was Maven Central
answering HTTP 429. The main integration job now installs the pinned OpenTofu
and Terraform clients. Linux replay of both remains.
[Failure analysis](evidence/2026-12-04/github-eca758f-durable-jobs-abandoned-attempts.json)

`81deca6` adds publisher-signed provider registries to the Terraform family
(ADR 0085). A repository's name is its provider namespace.
- **Publication.** A provider version is an uncompressed tar of its release
  files. The signature over SHA256SUMS must verify with the bundled key
  before anything commits. RSA, Ed25519 and bound signing subkeys verify in
  `internal/crypto`; cratectl itself signs nothing. Zips must match
  SHA256SUMS and are inspected without extraction.
- **Install.** Stock OpenTofu 1.12.6 verified the signature, installed the
  provider through sealed grants and loaded its schema.
- **Refusals.** Wrong-key, unsigned and tampered bundles were refused, as
  were linked zip members, readers, changed bytes and foreign namespaces.
- **Policy.** Denying a version's SHA256SUMS withdrew the version, so
  `init -upgrade` fell back to the older one. Delete, restore, review and
  another tenant behaved as for modules.
- **Results.** Four mutations each failed the test. `TestTerraform` passed
  with `-count=2` and the race detector. Server integration passed 278, with
  only the three Linux-only failures. The console passed 169 checks.
- **Local flake.** Store integration passed 267 with one failure: the local
  macOS PostgreSQL returned EINTR on a file open. That test fails the same way
  before this work, 3 of 15 runs at 832b056, and passes on Linux CI.

Terraform itself, Linux, provider mirrors and proxies remain.
[Terraform provider checkpoint](evidence/2026-12-04/terraform-providers-81deca6-stock-opentofu-local.json)

Main CI at `d4962d3` (run 47194601951) failed on both Linux hosts for one
reason: the runner image has `gem` but not `bundle`, so the RubyGems stock-client
test refused to run. Every other integration test passed there, including
Swift, the Terraform module test with the newly installed OpenTofu, and the
whole store package. The integration bootstrap now installs Ruby, Bundler and
Git LFS from Ubuntu's signed archive. A Linux replay of the RubyGems journey
remains.

`34023b5` adds hosted Git LFS object repositories (ADR 0086). Projects commit
`.lfsconfig` pointing at `/lfs/REPOSITORY`; Git itself stays on its own remote.
- **Transfers.** The batch API offers only SHA-256 object IDs and the basic
  adapter. Actions are five-minute grants sealed to the credential, object
  and operation and re-authorized on redemption. Uploads need a writer, and
  bytes that do not hash to the object ID never commit.
- **Clients.** Stock git 2.54.0 with git-lfs 3.8.1 pushed, cloned, pulled and
  passed `git lfs fsck`. Readers could not upload, tampered or rewritten
  grants returned 404, and a revoked reader's grant returned 401.
- **Policy.** Denial withdrew an issued grant and made checkout fail. Delete
  returned 410 per object until restore. Review held objects until allowed,
  and another tenant's equal object ID was not visible.
- **Mutations.** Four mutations were killed; three ineffective variants are
  retained.
- **Failures.** The store suite passed. Besides the three Linux-only Go
  tests, one server test hit a loopback port collision and then passed three
  times alone. Three full console runs each failed one different workflow
  while the host load average was 35 to 50 from processes outside this
  workspace. One of them is a real console defect in the source settings
  form, which load exposed; a fix is next. No console pass is claimed.

FMT.GIT-LFS hosted, authorization and lifecycle are implementing. File
locking, which needs a migration and a Linux upgrade baseline, SSH transfer,
proxies, groups and Linux replay remain.
[Git LFS checkpoint](evidence/2026-12-04/git-lfs-34023b5-stock-git-lfs-local.json)

`517ffe2` repairs the source settings defect that those console runs exposed.
The form copied advanced JSON edits into its structured fields from the
details toggle event, which browsers queue and coalesce. Opening, editing and
closing the panel before the event fired therefore dropped the edit from the
form, although a preview still used the JSON. The summary now opens and closes
the panel synchronously. The browser journey edits and closes within one task;
restoring the old handler failed exactly that step. The full console suite
then passed all 20 workflows at `517ffe2`, which includes Git LFS.
[Console source settings repair](evidence/2026-12-04/console-source-settings-toggle-517ffe2.json)

Main CI at `81deca6` (run 47198807186) also showed that the server integration
package now exceeds `go test`'s default 10-minute timeout on Linux runners:
the run panicked in the Swift test, apart from the known missing Bundler.
`make integration` and `make integration-race` now set a 45-minute package
timeout, within the job's 120 minutes. The same run's sbt 1 bootstrap failure
on amd64 was transient: every JVM job, sbt 1 on amd64 included, passed at
`34023b5`.

`be19540` adds hosted pub repositories (ADR 0087) and `5e7dc36` hosted
LuaRocks repositories (ADR 0088); `fd5934a` installs both stock clients on the
Linux integration runner.
- **Pub.** Stock Dart 3.14.2 published two packages with two versions each,
  resolved and ran them. Archives are inspected as inert files, and a
  pubspec's `publish_to` must name the repository it is sent to.
- **LuaRocks.** Stock LuaRocks 3.13.0 uploaded rockspecs and the source rocks
  it packed, then searched and installed them, and Lua 5.5.1 ran them.
  Rockspec identity is read by a literal-only lexer that never evaluates Lua.
  The API key travels in the path, as the stock client sends it.
- **Policy.** For both formats, readers could not publish. Denial and delete
  made clients fall back to the previous version, and restore returned them.
  Review held versions until allowed, and another tenant's equal names were
  not visible.
- **Mutations.** Eight mutations were killed; ineffective and invalid
  variants are retained.
- **Failures.** The first full store run lost PostgreSQL to the macOS
  "Interrupted system call" fault and is retained; its unchanged rerun
  passed. Besides the three Linux-only Go tests, the server run failed one
  proxy test, a real latency defect described below. The full console suite
  passed.

FMT.PUB and FMT.LUAROCKS hosted, authorization and lifecycle, and LuaRocks
search, are implementing. Flutter, binary rocks, proxies, groups, search for
pub and Linux replay remain.
[Pub checkpoint](evidence/2026-12-04/pub-fd5934a-stock-dart-local.json)
[LuaRocks checkpoint](evidence/2026-12-04/luarocks-fd5934a-stock-luarocks-local.json)

That server run exposed a proxy defect. With a tenant at its fetch limit, a
request for another path should be refused within about two seconds. The
resolver counted 40 polls instead of measuring time, so under host load each
poll's transaction stretched the refusal to 8.9 seconds. Two repairs added a
wall-clock limit (`d622324`, `f5ef332`). Both made the concurrent expired Go
proof refresh test fail about one run in five, while the original resolver
passed 40 of 40. A logically identical control also failed, and the busy
error comes from below the resolver loop. So the repair exposes a separate
timing-sensitive defect in concurrent proof refresh rather than causing it.
Both commits are reverted.
[Reverted saturation repair](evidence/2026-12-04/proxy-saturation-bound-reverted-local.json)

`839160b` repairs that defect. Go module and OCI proxy reads refuse busy
while a path is being fetched. A reader that saw a cache entry ready could
therefore lose a race with a sibling's refresh and return 503 to its client.
It now waits on the sibling's lease and retries. A new test holds the reader
between the two steps with a table lock; it failed every time before the
repair and passes after it. The proof refresh test passed 20 of 20.
[Readback repair](evidence/2026-12-04/proxy-readback-sibling-refresh-839160b-local.json)

`6cb2ecb` then bounds the saturation refusal by two seconds as well as the 40
polls. The race-detector group, including the saturation test, and the
server package passed apart from the three Linux-only Go tests.
[Saturation bound](evidence/2026-12-04/proxy-saturation-bound-6cb2ecb-local.json)

Linux CI at `fd5934a` passed Pub with stock Dart on amd64 and arm64, along
with Git LFS, RubyGems with Bundler, OpenTofu, Swift and the store package.
LuaRocks failed there. Ubuntu's LuaRocks 3.8.0 with Lua 5.1 needs a JSON
library, so the bootstrap now installs `lua-cjson` (`1f2b951`). With it,
LuaRocks uploaded, installed and searched on Linux but failed the identical
re-upload step. LuaRocks 3.8.0 ignores the source rock argument and packs a
new rock, which the server correctly refused. The test now accepts that
refusal from such clients and checks identical re-upload through the stock
upload calls on every client.
Main CI run 47239205633 at `025d11c` then passed all ten jobs. On Linux
amd64 and arm64 the server package, with the Pub and LuaRocks journeys,
passed plain and under the race detector, with Ubuntu's LuaRocks 3.8.0 and
Lua 5.1. Native Linux replay of both formats is done.
[Linux replay](evidence/2026-12-04/luarocks-pub-025d11c-linux-ci.json)

`933812b` adds hosted Conan 2 repositories (ADR 0089).
- **Client.** Stock Conan 2.35.0 uploaded recipe and package revisions,
  then listed, searched and installed them. The deployed files, including a
  symlink, were exact, and the stored manifests equal the client's.
- **Verification.** cratectl never runs recipes. A revision becomes visible
  only when its manifest hashes to the revision and lists exactly the stored
  files and archive members. `conaninfo.txt` must hash to its package ID, and
  archives are inspected as inert files.
- **Policy.** Readers could not publish and `conan remove` is refused.
  Denying or deleting any file of a revision withdrew it, and restore
  returned it. Review held revisions until every file was allowed, and
  another tenant's equal repository was not visible.
- **Mutations.** Ten mutations were killed. Two first survived and the test
  was strengthened. One invalid variant and a corrupted first harness are
  retained and discarded.
- **Failures.** The full server run failed the console session test, which
  pins the supported formats; `bbd9d8d` updates it. That test, the Conan
  journey and the console suite passed there. Apart from the three Linux-only
  Go tests, the rest of the server package and the store package passed.

FMT.CONAN hosted, search, authorization and lifecycle are implementing.
Conan 1, restart and interrupted upload remain.
[Conan checkpoint](evidence/2026-12-04/conan-933812b-stock-conan-local.json)

Main CI run 47247898076 at `bbd9d8d` passed all ten jobs after one rerun.
The first amd64 attempt passed the server package plain and under the race
detector, then its Maven conformance step failed when Maven Central answered
HTTP 429. The rerun passed. On Ubuntu amd64 and arm64 the server package,
with the Conan 2.35.0 journey, passed plain and under the race detector.
Native Linux replay of Conan is done.
[Linux replay](evidence/2026-12-04/conan-bbd9d8d-linux-ci.json)

`8b23438` adds hosted Ansible collection repositories (ADR 0090).
- **Client.** Stock ansible-galaxy (ansible-core 2.22.1) published four
  collection versions. It installed a collection with its dependency, a pin
  and a range, and downloaded exact bytes. Installed files and a symlink
  were exact.
- **Verification.** cratectl never runs collection content. `FILES.json`
  must match `MANIFEST.json`, list every member and give each file's
  SHA-256, and the upload must match the client's `sha256` field. Changed
  bytes for a published version are refused (409).
- **Policy.** Readers could not publish. Denial made install fall back,
  delete left nothing to install and restore returned it. Withdrawing an
  older version refreshed the client's cached version list. Review hid
  versions until allowed, and another tenant's equal repository was not
  visible.
- **Mutations.** Eleven mutations were killed. Three first survived and the
  test was strengthened; two invalid variants are retained and discarded.
- **Qualification.** The journey passed twice and under the race detector;
  the store package, the server package apart from the three Linux-only Go
  tests, and the console suite passed.

FMT.ANSIBLE hosted, authorization and lifecycle are implementing. Search
stays planned: ansible-galaxy has no collection search. Roles,
signatures, restart and interrupted upload remain.
[Ansible checkpoint](evidence/2026-12-04/ansible-8b23438-stock-galaxy-local.json)

Main CI run 47254198670 at `ed5634f` passed all ten jobs. On Ubuntu amd64
and arm64 the server package, with the Ansible journey and stock
ansible-core 2.22.1, passed plain and under the race detector. Native Linux
replay of Ansible collections is done.
[Linux replay](evidence/2026-12-04/ansible-ed5634f-linux-ci.json)

`5df2c70` adds hosted Hugging Face model and dataset repositories (ADR 0091).
- **Client.** Stock huggingface_hub 2.5.0 (`hf` and the library) created
  model and dataset repositories and uploaded two revisions with inline
  files, LFS weights and a deletion. It downloaded main, a commit and a
  single file, and listed and snapshotted trees, all with exact files.
- **Verification.** cratectl never loads repository files. Each revision is
  an immutable canonical commit document whose ID is its SHA-1. Stale
  parents (412), missing LFS objects, conflicting or escaping paths (422),
  absent deletions (404) and tampered LFS uploads never committed.
- **Policy.** Readers could not create, upload or redeem upload grants.
  Denying or deleting a revision's bytes moved main back and made its
  commit ID unresolvable; allowing and restoring moved it forward. Review
  hid revisions from readers while the writer kept committing, and another
  tenant's equal repository was not visible.
- **Mutations.** Nine mutations were killed. Two first survived and the test
  was strengthened. Three survive because another layer or invariant
  already refuses the case, and one was equivalent, so its redundant check
  was removed.
- **Qualification.** The journey passed twice and under the race detector;
  the store package, the server package apart from the three Linux-only Go
  tests, and the console suite passed.

FMT.HUGGINGFACE hosted, authorization and lifecycle are implementing. Xet,
branches, tags, search, restart and interrupted upload remain.
[Hugging Face checkpoint](evidence/2026-12-04/huggingface-5df2c70-stock-hub-local.json)

`8d677c8` adds Hugging Face search. Stock `hf models ls` and `hf datasets
ls` with `--search`, `--author`, `--limit` and `--sort last_modified`, and the
library's `list_models` with Link paging, listed exactly the matching
repositories whose `main` the reader can consume. Denial, review and tenant
boundaries applied to listings, and unsupported Hub filters were refused.
Eight of nine mutations were killed; the survivor is caught by per-type
resolution. The journey passed twice and under the race detector, and the
store package, server package and console suite passed apart from the three
Linux-only Go tests. A CAS reclamation test failed once on a too-strict
checkpoint count and passed five reruns; its assertion now checks the
invariant. FMT.HUGGINGFACE.SEARCH is implementing.
[Search checkpoint](evidence/2026-12-04/huggingface-8d677c8-stock-hub-search-local.json)

Main CI run 47269234500 at `5df2c70` passed all ten jobs on its first
attempt. The real PostgreSQL and stock-client jobs on Ubuntu amd64 and arm64
installed huggingface_hub 2.5.0 and ran the Hugging Face journey, plain and
under the race detector. Hosted, authorization and lifecycle now have a
Linux replay; search does not yet.
[Hugging Face Linux replay](evidence/2026-12-04/huggingface-5df2c70-linux-ci.json)

`a3f226f` makes the Conda daemon crash replay run in CI instead of skipping
without `CRATECTL_CONDA_DAEMON`. The campaign verifier refuses any source
whose integration tests can skip, so this skip had blocked whole-campaign
acceptance of every schema-20 commit.

`6a12551` adds Pub proxies (FMT.PUB.PROXY implementing; ADR 0093). Stock
dart 3.14.2 resolved and ran a two-package graph through a proxy of an owned
origin. Only versions whose archive lies inside the configured source were
listed, each pinned to its upstream SHA-256, and the retracted version was
skipped. Changed origin bytes and an archive whose pubspec differs from the
listing were refused and not cached. Denial, review, another tenant and
publication failed closed. Cached archives served a fresh dart cache after the
origin went offline and the server restarted. Fourteen mutations failed the
test; three survivors are each blocked by another check. The store package
passed, and the server package passed apart from the three Linux-only Go
tests; the Hugging Face test, first run without stock hf on PATH, passed on
rerun. The full console suite passed at `fd1abee` (171 assertions), including
creating a Pub proxy and its read-only client configuration. Origins that serve
archives from another host, public pub.dev and a Linux replay remain.
[Pub proxy checkpoint](evidence/2026-12-04/pub-proxy-6a12551-stock-dart-local.json)

`d017f08` adds Pub groups (FMT.PUB.GROUP implementing; ADR 0094). Stock dart
published to two hosted members and resolved and ran a graph through a group.
Each package name came from one member: its explicit namespace owner or the
first member holding any version. A denied owner version removed the package
instead of falling through to a lower member's different bytes. Archive URLs
were pinned to the owner's digest. Review, a restricted member, another tenant
and publication failed closed. Seven mutations failed the test; one survivor is
blocked by the shared admission check. The store package, the console suite
(171 assertions) and the server package passed apart from the three Linux-only
Go tests. Proxy members and a Linux replay remain.
[Pub group checkpoint](evidence/2026-12-04/pub-group-d017f08-stock-dart-local.json)

All eight CI runs at `a3f226f` passed on their first attempt, but its own
campaign verifier refused them as `unsupported_workflow`. It had never
registered the Conda proxy workflow. It also still expected the 19 browser
tests and 151 console assertions of its first campaign, while CI now runs 22
tests and 171 assertions. No schema-20 commit could therefore be whole-campaign
accepted. `83ba36d` adds a reviewed Conda proxy family (two Linux jobs, exact
steps, a report bound to the candidate's own source and its PASS line).
`54bcf26` counts browser tests from the candidate's Playwright specs and pins
the current console count (172 with `--require-clean-build`); retained
historical reports keep their original counts. A scratch copy of this verifier
with the console count set to a3f226f's 171 accepted a3f226f's eight runs and
30 jobs, so no other check is stale. The schema-20 candidate is now this push;
migration 21 (credential administration, ADR 0092) waits for its acceptance.

`5a76052` passed all 26 original jobs across six workflows on their first
attempt. Its unchanged exact-source verifier, run locally in a clean detached
clone, accepted the campaign for schema 20. Independent download of all 26 job
logs matched the verifier's sizes and SHA-256 values. Browser, Conda proxy and
the other path-selected workflows were not triggered by this push; they are
unselected, not passes. Schema 20 is therefore whole-campaign qualified, and
migration 21 may now be appended.
[Schema-20 campaign acceptance](evidence/2026-12-04/github-5a76052-exact-local-accepted.json)

`c78f969` adds Ansible proxies (FMT.ANSIBLE.PROXY implementing; ADR 0095).
Stock ansible-galaxy installed a dependency graph through a proxy of an owned
Galaxy v3 origin. The proxy reads the version list with its own limit and
offset and never follows the origin's links. It reads a version's detail only
for a listed version a client asks for, and only when the download lies inside
the source. Downloads are pinned to the advertised SHA-256. Changed bytes, a
manifest whose dependencies differ from its detail, denial, review, another
tenant, an offline origin and a restart failed closed or kept serving as
designed. Eleven mutations failed the test; the surviving size check is
covered by the digest pin. The store package, the console suite (172
assertions locally, so 173 in CI; `CONSOLE_CHECKS` moves with it) and the
server package passed apart from the three Linux-only Go tests. Public Galaxy,
Token-only upstream authentication and a Linux replay remain.
[Ansible proxy checkpoint](evidence/2026-12-04/ansible-proxy-c78f969-stock-galaxy-local.json)

`dc9db11` adds Ansible groups (FMT.ANSIBLE.GROUP implementing; ADR 0096). Stock
ansible-galaxy published to two hosted members and installed a dependency graph
through a group. Each collection came from one member: an explicit
`NAMESPACE/NAME/` or `NAMESPACE/` owner, or the first member holding any
version. A denied owner version withdrew the collection instead of falling
through to a lower member's bytes. Downloads were pinned to the owner's digest.
Review, a restricted member, another tenant and publication failed closed. Six
mutations failed the test; the survivor is blocked by the shared admission
check. The store package, the console suite (172 assertions) and the server
package passed apart from the three Linux-only Go tests. The race and store
steps were rerun after another workspace's PostgreSQL briefly exhausted shared
memory. Proxy members and a Linux replay remain.
[Ansible group checkpoint](evidence/2026-12-04/ansible-group-dc9db11-stock-galaxy-local.json)

`1171ab5` appends migration 21: tenant service credential administration
(AUTH.ROTATION and AUTH.REVOCATION implementing; ADR 0092). Tokens get public
`ctk_` IDs. List, issue, revoke and rotate run through database functions
that act only for an active admin credential of the transaction's tenant.
The CLI writes new tokens only to new private files. The console lists and
revokes but never sees a token. With the candidate CLI and stock
huggingface_hub 2.5.0, revocation stopped uploads, downloads and an earlier
transfer grant on the next request. Grace rotation and grace revocation kept
the old token only until the shortened expiry. A reader's hash was refused
even when it called the database functions directly. The last admin could not
revoke itself. Another tenant saw nothing, and a second server saw the same
state. The schema 20 to 21 upgrade from the retained `5a76052` daemon passed
121 lifecycle assertions. The console passed 179 assertions and 23 browser
tests. All three mutants were killed once the test called the functions
directly. The CI verifier's console count moves to 180, so schema 21 needs
the next commit's campaign. Native Linux replay remains.
[Credential administration checkpoint](evidence/2026-12-04/credentials-1171ab5-stock-hf-local.json)

`9601b37` adds RubyGems proxies (FMT.RUBYGEMS.PROXY implementing; ADR 0097).
The upstream `versions` index is passed through after a line check. Info files
are rebuilt from admitted catalogs under current policy, with a preamble so
clients always revalidate them. Each archive is stored under the SHA-256 its
info line advertised. Stock gem and Bundler 4.1.0 and 3.0.3 installed a
two-gem graph through a proxy of an owned origin. Changed origin bytes were
refused with 502 and a changed specification with 409, and neither was cached.
A cached archive was refused once the refreshed info line no longer matched
it. Denial, review, another tenant and publication failed closed. Cached
releases served fresh clients after the origin went offline and the server
restarted. Nine mutations failed the tests; one survivor is blocked by the
cached artifact's decision check. The first Linux run, at `a3bff97`, failed:
RubyGems 3.4.20 probes the source root, got 404 and fell back to the Marshal
specs indexes, which a proxy does not serve. `9601b37` answers the root, and
Linux CI then passed on amd64 and arm64. The store package, the console
(180 assertions) and the server package passed, apart from the three
Linux-only Go tests.

`a3bff97` also repairs the legacy-adoption check for migration 21. Existing
tokens gain a random public ID and empty administration fields; every
original field is unchanged. `9601b37` retries the SBT bootstrap when the
public tool repository answers a shared runner with HTTP 429. That bootstrap
failed this way at `1171ab5` and `a3bff97`; no cratectl response is retried.
Schema 21 is whole-campaign accepted at `9601b37`. All six selected
workflows passed, and their 26 original job logs matched the unchanged
exact-source verifier.
[RubyGems proxy checkpoint](evidence/2026-12-04/rubygems-proxy-9601b37-stock-gem-bundler-local.json)
[Schema 21 campaign](evidence/2026-12-04/github-9601b37-exact-local-accepted.json)

`4de36f9` adds RubyGems groups (FMT.RUBYGEMS.GROUP implementing; ADR 0098).
A group reads hosted members in order. Each gem name belongs to its explicit
namespace owner, or else to the first member holding any archive of it in
any state. Indexes, the dependency API, gemspecs and downloads come only from
that owner. Stock gem and Bundler 4.1.0 and 3.0.3 installed a two-gem graph
through two member orders. A denied owner release withdrew the gem rather
than falling through to a lower member's different bytes. Review, a
restricted member, another tenant and publication (405) failed closed. Nine
mutations failed the tests; two survivors are blocked by download admission
and the shared read-only router. Linux CI run 47335942013 passed the store
and server packages on amd64 and arm64 with RubyGems 3.4.20. Its amd64 job
then failed in stock-client conformance when Maven Central answered HTTP 429;
`08edaee` retries that refusal only, and `7af1862` tests the retry. Locally, 15 server tests failed once to
connect after the fixture PostgreSQL restarted on a macOS interrupted system
call, and all passed on rerun at the same candidate.
[RubyGems group checkpoint](evidence/2026-12-04/rubygems-group-4de36f9-stock-gem-bundler-local.json)

`b0eca41` adds Conan groups (FMT.CONAN.GROUP implementing; ADR 0099). Each
recipe name belongs to its explicit namespace owner, or else to the first
hosted member holding any file of it, even an incomplete or denied one.
Revision lists, package and reference search and downloads come only from
that owner. Stock Conan 2.35.0 installed a two-recipe graph through three
member orders, and served the owner's bytes when two members held one
revision with different archives. A denied, deleted or incomplete owner
revision withdrew the recipe rather than falling through. Review, a
restricted member, another tenant and uploads (405) failed closed. Seven
mutations failed the tests; three survivors are layered or equivalent. One
store test failed once on a macOS PostgreSQL interrupted system call and
passed three times on rerun. Linux CI run 47343336893 passed the store
and server packages on amd64 and arm64 with Conan 2.35.0.
[Conan group checkpoint](evidence/2026-12-04/conan-group-b0eca41-stock-conan-local.json)

`3ea1c69` adds Terraform groups (FMT.TERRAFORM.GROUP implementing; ADR 0100).
Each module, and each provider type, belongs to its explicit namespace owner
or else to the first hosted member holding any file of it. Module versions,
search, download descriptions, grants and provider version lists come only
from that owner, and provider files keep the owner's namespace and signing
key. Stock OpenTofu 1.12.6 ran init and apply of a nested module graph and a
signed provider through two member orders. A denied owner version withdrew
the module or provider, including grants issued before the denial. Review, a
restricted member, another tenant and publication (405) failed closed. Nine
mutations failed the tests; two survivors are equivalent or layered. The
full local store package passed; the server package had only the three
Linux-only Go failures. Linux CI run 47352179327 passed the store and
server packages on amd64 and arm64 with OpenTofu 1.13.9. HashiCorp
Terraform is pending.
[Terraform group checkpoint](evidence/2026-12-04/terraform-group-3ea1c69-stock-opentofu-local.json)

`c601fac` adds Conan proxies (FMT.CONAN.PROXY implementing; ADR 0101). The
remote's revision and file lists are cached as catalogs. Each revision is
filled as a client uploads one: files inspected with the hosted rules, then
the manifest, which must verify against them, before the revision is
listed. Files a cached manifest binds never change. Stock Conan 2.35.0
installed a two-recipe graph through the proxy with the remote's exact
bytes. `latest` fell back past a revision whose files did not verify, and a
remote serving other archive bytes for a cached revision could not replace
them. Denied, deleted and failed revisions were withdrawn, review listed
only complete allowed revisions, and install worked from cache with the
remote down. Uploads, deletes (405) and another tenant failed closed. Nine
mutations failed the tests; five survivors are layered, concurrency-only or
equivalent. The full local store package passed; the server package had
only the three Linux-only Go failures. Linux CI run 47381712473 passed the
store and server packages on amd64 and arm64 with Conan 2.35.0. Conan 1 is
pending.
[Conan proxy checkpoint](evidence/2026-12-04/conan-proxy-c601fac-stock-conan-local.json)

`1fb8b21` adds Terraform proxies (FMT.TERRAFORM.PROXY implementing; ADR
0102). The remote's service discovery and version lists are cached as
catalogs. A module version is filled only from a plain `.tar.gz` location
inside the upstream that passes the publication rules. A provider version is
filled only when its SHA256SUMS verifies with a key the remote serves, and
each zip only at the digest SHA256SUMS lists. Cached version files are never
fetched again. Stock OpenTofu 1.12.6 installed a nested module graph and a
signed provider through the proxy with the remote's exact bytes. An archive
without configuration, a forged signature and a substituted zip each failed
one install and stayed unlisted until the remote served verifying bytes. A
remote that moved a cached version could not replace it. Denial, deletion,
a denied key and review withdrew versions, and install worked from cache
with the remote down. Writes (405) and another tenant failed closed.
Fourteen mutations failed the tests; four survivors are layered. The full
local store package passed; the server package had only the three
Linux-only Go failures. HashiCorp Terraform is pending. Linux CI run
47397100642 passed the store and server packages on amd64 and arm64
with OpenTofu 1.13.9.
[Terraform proxy checkpoint](evidence/2026-12-04/terraform-proxy-1fb8b21-stock-opentofu-local.json)

`4e92d2f` adds Swift groups (FMT.SWIFT.GROUP implementing; ADR 0103). Each
package identity belongs to its explicit scope or package owner, or else to
the first hosted member holding any release of it in any state. Release
lists, metadata, manifests, archives and identifier lookup come only from
that owner. Stock SwiftPM (Apple Swift 6.4) resolved, built and ran a
two-package graph through two member orders. A denied or deleted owner
release withdrew the package rather than falling through to a lower
member's different bytes. Review, a restricted member, another tenant and
publication (405) failed closed. Ten mutations failed the tests; one survivor is
layered by the shared read-only router. The full
local store package passed; the server package had only the three
Linux-only Go failures. Linux CI run 47403612189 passed the store and
server packages on amd64 and arm64 with the runner image's unpinned Swift.
[Swift group checkpoint](evidence/2026-12-05/swift-group-4e92d2f-stock-swiftpm-local.json)

`ab06ee2` adds Swift proxies (FMT.SWIFT.PROXY implementing; ADR 0104). The
remote's release lists are cached as catalogs. Each release is filled only
when its archive has exactly the checksum the remote's release metadata
names and passes the publication rules; signed releases are refused until
signatures are verified, and cached releases are never fetched again. Stock
SwiftPM (Apple Swift 6.4) resolved, built and ran a two-package graph
through the proxy with the remote's exact bytes. A forged checksum, a
signed release, an archive without a manifest and metadata naming another
package each failed and stayed unlisted until the remote served verifying
bytes; a release the remote marked unavailable was never listed. A remote
that moved a cached release could not replace it. Denial, deletion and
review withdrew releases, and with the remote down the stale catalog listed
only cached releases and SwiftPM built from them. Publication (405) and
another tenant failed closed. `POST /login` now answers as a read on every
Swift repository, which ADR 0103 had claimed for groups before the shared
router allowed it. Sixteen mutations failed the tests; one survivor is
layered. The full local store package passed; the server package had
only the three Linux-only Go failures. Linux CI run 47412210963 passed
the store and server packages on amd64 and arm64 with the runner image's
unpinned Swift.
[Swift proxy checkpoint](evidence/2026-12-05/swift-proxy-ab06ee2-stock-swiftpm-local.json)

`6e95cf0` adds LuaRocks groups (FMT.LUAROCKS.GROUP implementing; ADR 0105).
Each rock name belongs to its explicit owner, or else to the first hosted
member holding any rockspec or source rock of it in any state. The manifest
and file reads come only from that owner. Stock LuaRocks 3.13.0 with Lua 5.5
installed, searched and ran a two-rock graph through two member orders and
an explicit owner; a lower member's newer version of an owned rock was never
offered. Denied or deleted owner files withdrew the version rather than
falling through to a lower member's different bytes. Group and member
review, a restricted member, another tenant and uploads (405) failed closed.
Thirteen mutations failed the tests; three survivors are layered by
serve-time readmission and by LuaRocks proxies not existing. The full local
store package passed; the server package had only the three Linux-only Go
failures. Linux replay is pending.
[LuaRocks group checkpoint](evidence/2026-12-05/luarocks-group-6e95cf0-stock-luarocks-local.json)

`f3b86a2` adds LuaRocks proxies (FMT.LUAROCKS.PROXY implementing; ADR 0106).
The remote's Lua manifest is read with a literal-only parser that never runs
it. A rockspec is filled only when it declares the rock its file names, and a
source rock only when it carries exactly the cached rockspec of its version;
cached files are never fetched again. LuaRocks servers publish no checksums,
so integrity is trust on the first verified fill and review is the control.
Stock LuaRocks 3.13.0 installed, searched and ran a two-rock graph through
the proxy with the remote's exact bytes. A rockspec naming another rock, a
source rock that is not a zip and one carrying another rockspec stayed
unlisted until the remote served verifying bytes; moved remote bytes could
not replace cached files. Denial, deletion and review withdrew versions, and
cached versions installed with the remote down while an unread version
stayed unlisted. Fifteen mutations failed the tests; three survivors are
layered. The full local store package passed; the server package had only
the three Linux-only Go failures. Linux and luarocks.org replays are pending.
[LuaRocks proxy checkpoint](evidence/2026-12-05/luarocks-proxy-f3b86a2-stock-luarocks-local.json)

`3371003` adds Git LFS proxies (FMT.GIT-LFS.PROXY implementing; ADR 0107).
The batch API answers cached objects through the shared read path and grants
downloads for the rest; redeeming a grant asks the remote's batch API for the
object and follows its transfer action only inside the upstream URL or an
approved download source, with that authority's credential or the action's
own Authorization. Bytes are cached only when they hash to the object ID at
the requested size, and cached objects are never fetched again. Stock git
2.54.0 and git-lfs 3.8.1 cloned through the proxy with the remote's exact
objects. Forged and short bytes were never cached, actions outside approved
authorities, with a reserved header or an unpermitted signed query were never
followed, cached objects cloned with the remote down, and missing objects,
denial, deletion, review, uploads and another tenant failed closed. Ten
mutations failed the tests; two survivors are layered. The full local store
package passed; the server package had only the three Linux-only Go
failures; the console suite passed 185 assertions. Linux replay is pending.
[Git LFS proxy checkpoint](evidence/2026-12-05/git-lfs-proxy-3371003-stock-git-lfs-local.json)

Main CI run 47158836145 at `309b9cf` passed all ten jobs. This includes the
real PostgreSQL and stock-client jobs on Linux amd64 (job 144474225495) and
arm64 (job 144474225759), and source and unit on macOS ARM64. It is the first
full Linux replay of the Conda and Helm CI repairs (16a44ee) and covers the
Helm HTTP hosted and group tests. Helm proxies, Swift and RubyGems were later
and still await their Linux runs.

## Latest whole accepted source

`fc54a58` passed all 35 original jobs across ten workflows. The unchanged
exact-source verifier accepted 103 reports. The independent comparison
matched 55 source contracts, 28 safe job summaries, the selection summary
and three package transfers. Both original CRAN source-group jobs passed.
[Exact CRAN ordered group campaign](evidence/2026-11-19/github-fc54a58-exact-local-accepted.json)

Both `ff0f805` and `4e15a9f` passed all 35 original jobs across ten
workflows. Each unchanged exact-source verifier accepted 103 reports. The
independent comparison matched 51 source contracts, 28 safe job summaries,
the selection summary and three package transfers per candidate.
[Exact ordered Composer campaign](evidence/2026-11-19/github-ff0f805-exact-local-accepted.json)
[Exact hosted Composer campaign](evidence/2026-11-19/github-4e15a9f-exact-local-accepted.json)

`2029b26` passed all 28 original jobs across seven workflows. The exact
verifier accepted 84 reports. Independent comparison matched 21 safe job
summaries, the selection summary, 45 source contracts and three transfers.
Both stock NuGet proxy jobs and all eight JVM jobs passed.
[Exact NuGet proxy campaign evidence](evidence/2026-11-19/github-2029b26-exact-local-accepted.json)

`df7a07a` passed all 32 original jobs across nine workflows. The unchanged
verifier accepted 88 reports. Independent comparison matched 25 safe job
summaries, the selection summary, 43 exact source contracts and three transfer
records. The original combined Maven index and all eight JVM jobs passed.
[Exact ordered Maven campaign evidence](evidence/2026-11-19/github-df7a07a-exact-local-accepted.json)

`7295441` passed all 32 original jobs across nine workflows. The unchanged
verifier accepted 88 reports. Independent comparison matched 25 safe job
summaries, the selection summary, 41 exact source contracts and three transfer
records. Both native stock-client suites and the ordered OCI catalog jobs
passed.
[Exact ordered OCI campaign evidence](evidence/2026-11-19/github-7295441-exact-local-accepted.json)

`586eb5d` passed all 32 original jobs across nine workflows. The unchanged
local verifier accepted 88 reports. Independent comparison matched 25 safe
job summaries, the selection summary, 41 exact source contracts and three
transfer records. Hosted OCI catalog and both main stock-client jobs passed.
[Exact hosted OCI campaign evidence](evidence/2026-11-19/github-586eb5d-exact-local-accepted.json)

`9877dd9` passed all 34 original jobs across ten workflows. Its unchanged
local verifier accepted 90 reports. Independent comparison matched 27 safe
job summaries, the selection summary, 39 exact source contracts and three
transfer records. Both original native Python jobs and the two main
stock-client suites passed.
[Exact Python search campaign evidence](evidence/2026-11-19/github-9877dd9-exact-local-accepted.json)

`8ddda89` passed all 32 original jobs across nine workflows. Its unchanged
local verifier accepted 88 reports. Independent comparison matched 25 safe
job summaries, the selection summary, 37 exact source contracts and three
transfer records. The two native Linux npm jobs and both main stock-client
jobs passed at their original attempts.
[Exact npm search campaign evidence](evidence/2026-11-19/github-8ddda89-exact-local-accepted.json)

`56a9d40` passed all 32 original jobs across nine workflows. Its unchanged
local verifier accepted 88 reports. Independent comparison matched 25 safe
job summaries, the selection summary, 35 exact source contracts and three
transfer records. Both Linux public Cargo jobs passed the canonical lockfile
replacement replay. The main stock-client jobs passed on both architectures.
[Exact public Cargo campaign evidence](evidence/2026-11-19/github-56a9d40-exact-local-accepted.json)

`f65b296` passed all 28 original jobs across seven workflows. Its unchanged
local verifier accepted 84 reports, with 33 exact source contracts and three
transfer records independently matched. Both native Linux stock Cargo jobs
qualify bounded cached search across hosted, proxy and group repositories.
[Exact Cargo search campaign evidence](evidence/2026-11-19/github-f65b296-exact-local-accepted.json)

`383b444` passed all 31 original jobs across eight workflows. Its unchanged
local verifier accepted 99 reports, including the mixed Cargo group and
three focused Chromium workflows. All original job logs, safe summaries,
33 source contracts and three transfer records independently match.
[Exact mixed-group campaign evidence](evidence/2026-11-19/github-383b444-exact-local-accepted.json)

`ab6e559` passed all 33 original jobs across nine workflows. Its unchanged
read-only verifier ran locally at the same exact schema 19 commit and
accepted 101 reports. Independent comparison matched 33 original job logs,
26 safe job summaries, the selection summary, 33 source contracts and
three transfer records. The selected lanes include stock Cargo, both native
PostgreSQL client suites, both provider jobs and the Chromium campaign.
[Exact schema 19 verifier evidence](evidence/2026-11-19/github-ab6e559-exact-local-accepted.json)

`6c4d583` passed all 32 original GitHub jobs across nine workflows. Its
unmodified read-only verifier ran locally from the same source and accepted
86 reports. Independent comparison matched all 32 logs, 25 safe job
summaries, the selection summary, 30 source contracts, and three transfer
records. This acceptance covers the selected schema 18 campaign.
[Exact local verifier evidence](evidence/2026-11-19/github-6c4d583-exact-local-accepted.json)

`b88d397` passed all 28 original jobs across seven workflows. The read-only
verifier ran from the same commit and accepted 21 safe job summaries plus
the selection summary, covering 82 reports. Independent comparison matched
all 28 original logs, the summaries, and 26 source contracts. Both native
Linux stock-client jobs and x64 Chromium passed. The selected campaign
leaves the strict Go, focused NuGet, and later packaging lanes open.
[Exact-source evidence](evidence/2026-11-18/github-b88d397-exact-accepted.json)
[Original GitHub verifier](https://github.com/ctlplne/cratectl/actions/runs/44346071001)

[Earlier whole acceptance at 78a5983](evidence/2026-11-07/github-78a5983-checkpoint.json) passes all26 original
jobs/six workflows,19 unchanged safe members and80 reports. Actual read-only
[verifier42435561789](https://github.com/ctlplne/cratectl/actions/runs/42435561789),
job128593534916, runs from78a itself. All26 original log hashes/byte counts,
19 member/80 raw-report hashes and20 source contracts independently match.
Its actual component inventory is35 functions:7 transport+12 report+16 acceptance.
The earlier23success/3live partial snapshot remains an immutable historical record.
No native job was restarted, cancelled or replaced.

Both Linux hosts pass296 PostgreSQL/118 named Go functions normally/race,
312 stock Go/683 baseline checks and17 historical binaries/22 upgrade reports.
Three source hosts pass66 fuzz targets. Main x86 Chromium passes19 workflows/
151 checks with four declared response stand-ins. Focused browser/library/strict
were unselected in this source and provide no pass.

[ADR0073](docs/adr/0073-native-go-replacement-and-exclusion-differentials.md)
qualifies five SDK replacement/exclusion comparisons after actual PostgreSQL,
trusted TLS, candidate CLI, external signing and signed collection, followed by
source shutdown and31 empty command networks per function invocation. Logical/
physical ordering, dependency-local directives and excluded-only/lower-direct-root
behavior retain exact h1/inert bytes. No package execution or full closure claim.

The52 portable stages retain original16/common18/requirement18 controls. The
requirement transfer binds22 originals/three separate fingerprints/distinct actual
API runners,17 helper and25 consumer empty command networks and actual SIGPIPE
acknowledgement-loss replay. Original collector SIGKILL/renewal/stale-generation/
corrupt-prefix/original-receipt controls remain. Transport/bootstrap responses
are owned stand-ins, not a production trust issuer or disconnected installer.
[12c6](evidence/2026-11-07/github-12c6c49-checkpoint.json),
[f9](evidence/2026-11-07/github-f9fa987-checkpoint.json),
[f320](evidence/2026-11-07/github-f32031b-checkpoint.json) and
[52](evidence/2026-11-07/github-52dca42-checkpoint.json) retain their own exact scope.

## Later original source completed with strict failures

[2a0268c](evidence/2026-11-18/github-2a0268c-original-failure-checkpoint.json)
finished31 original jobs/eight workflows:28 success,three strict failures,zero
job skips. All31 original logs and24 unchanged safe members/85 reports are
retained. The base26 and two NuGet-library jobs passed. All three actual native
Go1.27.3 strict profiles fail the original altered-ZIP trust-state assertion:
six controls pass, initial ZIP rejection occurs, an untrusted sum remains and
retry extracts altered inert bytes. DEFECT0126 remains open. This is a failed
selected campaign, with no whole acceptance; nothing was rerun or weakened.

That source includes [ADR0074](docs/adr/0074-windows-private-configuration-handles.md)
and DEFECT0147's bounded-read overflow repair. The normal/race source gates on
three native non-Windows hosts passed. Actual Windows runtime is absent from
2a and78a. The0147 first local failure and all earlier failed campaigns remain.

## Native Windows CLI checks passed on x64 and ARM64

[ADR0075](docs/adr/0075-native-windows-cli-qualification.md) and its
[development records](evidence/2026-11-18/windows-npm-private-development.json) add two
GitHub-hosted native x64/ARM64 profiles, exact clean CLI/driver/SDK identities,
fifteen required functions and five bounded managed commands. Each command is
assigned at creation to an owned Windows Job Object before its initial thread
resumes. Output/time bounds, actual descendant cancellation and zero remaining
owned processes are mandatory. Closed safe evidence binds twenty-three source hashes;
first-failure output has protected ACLs and encrypted-only diagnostic retention.

Both `a0e646d` native jobs pass ACL, NTFS, sharing, protected npm configuration
output, and process controls. The read journey uses an owned trusted-TLS
management stand-in. Windows server operation, offline collection, bootstrap and
installation remain open.

The workflow plus custom validator close22 files. Both original20-contract
records above were retained and checked against their original logs and members.
Source test inventories remain296PG/118Go/66fuzz. Skips and compile-only checks
never count as passes.

The push of `6d41573` started nine workflows, including the [native Windows
workflow](https://github.com/ctlplne/cratectl/actions/runs/44295026661). All run
IDs bind to the first attempt in the [campaign start record](evidence/2026-11-18/github-6d41573-started.json).

Both `6d41573` Windows jobs failed during process cleanup. The native replay at
`5551f52` passed the process suite and nine configuration functions on both hosts,
including protected npm output. Both jobs failed the DACL inheritance fixture.
The fixture repair explicitly unprotects the DACL and verifies the installed
control bits before checking refusal. [Original process failures](evidence/2026-11-18/github-6d41573-first-failures.json)
[Native replay and fixture repair](evidence/2026-11-18/github-5551f52-windows-fixture-failure.json)

The fixture repair is on `a0e646d`. Its [Windows replay](https://github.com/ctlplne/cratectl/actions/runs/44297755759)
and six baseline workflows are recorded in the [original run inventory](evidence/2026-11-18/github-a0e646d-started.json).
The earlier campaigns retain their original job IDs and outcomes.

Each original Windows job passed all 15 functions and five managed commands.
Both retained reports match their original workflow logs, artifact digests and
23 source hashes in Git. [Native Windows evidence](evidence/2026-11-18/github-a0e646d-windows-native.json)

The original `6d41573` campaign closed with 24 passing jobs and nine failures.
The retained selection and 24 safe summaries cover 85 underlying reports.
The Linux x64 Chromium command reached its five-minute deadline after logging
18 of the 19 workflows as passed. The full-suite budget is now ten minutes.
The per-test and focused-suite budgets remain in effect, and native qualification
of the new budget is pending. [Original campaign](evidence/2026-11-18/github-6d41573-original-completed.json)
[Chromium deadline evidence](evidence/2026-11-18/github-6d41573-chromium-deadline.json)

The original `5551f52` candidate closed with 22 passing jobs and six failures.
Its Linux x64 Chromium command also reached the five-minute deadline without a
final Playwright report. The other failures were both native Windows fixture
jobs and all three npm audits.
[Original replay outcomes](evidence/2026-11-18/github-5551f52-original-completed.json)

The `b00aa94` push started nine first-attempt workflows for the Chromium
deadline and private credential file changes.
[Replay run inventory](evidence/2026-11-18/github-b00aa94-started.json)
Both native Windows jobs at `b00aa94` passed the same 15 CLI functions and five
managed commands. The original logs, reports and 23 source hashes per job
matched. [Replay Windows evidence](evidence/2026-11-18/github-b00aa94-windows-native.json)
All three focused Chromium jobs passed at that source. Repair, retention and
NuGet ran five fresh database repetitions each and completed 160 assertions in
total. [Focused Chromium evidence](evidence/2026-11-18/github-b00aa94-focused-browser.json)

The earlier `a0e646d` campaign closed with 25 passing jobs and three npm audit
failures. Its Linux x64 Chromium step completed all 19 workflows and 151
assertions before the original deadline, with no unexpected, skipped or flaky
tests. All 28 original logs and 82 reports are retained.
[Original a0e646d outcomes](evidence/2026-11-18/github-a0e646d-original-completed.json)

The `b00aa94` campaign closed with 28 passing jobs and six failures. The larger
Chromium budget replay passed all 19 workflows and 151 assertions. Both Linux
hosts passed 683 stock-client and 30 blank-install assertions each. Three npm
audits and three strict Go trust-state jobs failed. The retained selection and
27 safe summaries cover 100 underlying reports.
[Original b00aa94 outcomes](evidence/2026-11-18/github-b00aa94-original-completed.json)

## Go security patch

Govulncheck reported GO-2026-6859 against the Go 1.27.3 source configuration
and both local binaries. Go 1.27.4 contains the upstream `net/http` fix. The
build, stock-client checks and evidence validators now require Go 1.27.4. The
same scanner and feed found no match for this advisory after the rebuild. See
the [local security record](evidence/2026-11-18/go-1.27.4-security-development.json).

The changed `go.mod` selects the strict Go and NuGet library jobs alongside
the Windows and baseline jobs. Expect 33 jobs across nine workflows, with 26
safe members and 87 reports if every selected job passes. Use the actual API
inventory. The strict Go 1.27.4 jobs on both Linux architectures and macOS
reproduced DEFECT0126. The three source jobs also failed the npm build-tool
audit. Full security and packaging qualification remain open.

At `7bc1f69` the console build removed Vite and its affected picomatch
dependency. The original high-severity npm audit returned zero findings for
the rebuilt lockfile. The pinned assets reproduced byte-for-byte, and native
macOS ARM64 Chromium with real PostgreSQL passed 19 workflows and 151
assertions with zero skips, flakes or unexpected results.
[Audit and browser replay](evidence/2026-11-18/console-esbuild-7bc1f69-native.json)
At `9563f96`, the local build, unit, race, full lint and embedded asset checks
passed. The lint catalog now checks the exact file inventory and keeps the
original source job failures.
[Local gates](evidence/2026-11-18/local-gates-9563f96.json)

## Local candidate qualification

At `12b1968`, the real PostgreSQL store and OCI conformance packages passed.
The server package failed three checks that require Linux network namespaces.
Stock-client conformance reached 677 assertions and failed at NuGet metadata
case 46 with the actual macOS .NET 10.0.403 SDK. The exact source and outcomes
are in the [local candidate evidence](evidence/2026-11-18/local-12b1968-qualification.json).
The same SDK on Ubuntu retained both declarations with default globalization
and collapsed them in invariant mode. The macOS SDK collapsed them in both
modes. This isolates the original discrepancy to the SDK's treatment of the
same flag pair under different globalization settings.
[NuGet comparison](evidence/2026-11-18/nuget-supplementary-globalization.json)
The stock macOS SDK also restored the same two packages from the registered
feed and the original folder archives for three owned flag cases. All three
produced identical asset graphs and exact original package bytes. The raw
supplementary cardinality discrepancy remains an open metadata check.
[Stock restore evidence](evidence/2026-11-18/nuget-stock-restore-5d2d978-arm64.json)

The local candidate evidence also retains the open build-tool npm advisory and
the date of the Trivy database used for the Linux ARM64 binary scan.

At `6d41573`, the clean macOS ARM64 candidate passed all 30 assertions in the
blank native installation journey. It created a private npm configuration,
refused overwrite, published with stock npm over independently trusted TLS, and
kept the artifact and policy through restart. This scope uses one owned
PostgreSQL instance and a filesystem store.
[Installation evidence](evidence/2026-11-18/installation-b19d3ac0ac.json)

At `05bd89a`, all eight focused administrative credential checks passed on
macOS ARM64 with real PostgreSQL. They covered private provisioning output,
cleanup after a database error, overwrite refusal, bounded private revocation
input and authentication before and after revocation.
[Credential transaction evidence](evidence/2026-11-18/credential-05bd89a-native.json)

`cratectld serve` now uses the shared bounded private reader for upstream
credentials. Normal and race tests and vet passed on macOS ARM64. Both
`b00aa94` Linux stock-client jobs passed the complete baseline with the repair.
[Development evidence](evidence/2026-11-18/upstream-private-input-development.json)

The worker now requires private regular files for its identity configuration
and tokens. Local normal and race tests and vet passed. The worker rejects
nonregular identity input before database setup, and its JSON parser accepts
only one object within the configured budget.
[Worker input evidence](evidence/2026-11-18/worker-private-input-development.json)
At `5d2d978`, the fresh Linux ARM64 Docker run authenticated the worker with its
generated private files and processed the PostgreSQL publication intents.
[Native worker replay](evidence/2026-11-18/worker-private-5d2d978-native.json)

The blank Compose evaluation passed 20 checks at `498a078` on a Linux ARM64
Docker engine on macOS. The empty database reached schema 18 with forced RLS
on all 57 tenant tables. The registry and worker ran without database owner
credentials. Stock npm published over trusted TLS, respected exact-digest
review and installed the original bytes after a full stop and restart.
[Compose qualification](evidence/2026-11-18/compose-498a078-arm64.json)

The new Compose CI profile runs the same 20 checks on dedicated native x64 and
ARM64 Linux jobs. Each report binds its toolchain, image, binaries and 12 source
files. The campaign verifier now checks 24 workflow and report-extractor files.
Retained earlier verdicts keep their original scope.
The reusable driver passed locally at `0f77078`. The same commit started the
first two hosted Compose jobs and six baseline workflows.
[Compose CI inventory](evidence/2026-11-18/github-0f77078-started.json)
Both first hosted Compose jobs failed the safe-render check. Compose
2.38.2 exposed an inert environment value during local diagnosis. The
launcher now passes empty files to render, build, cleanup and runtime startup.
The database and initializer each receive their own private file. The
same-version render passes with the repaired inputs.
[Original native failures](evidence/2026-11-18/github-0f77078-compose-original.json)
The repaired full local Compose journey passed all 20 checks at `675177f`.
The same commit is running its first native Compose dispatch alongside the six
baseline push workflows. [Repaired local replay](evidence/2026-11-18/compose-675177f-arm64-local.json)
[Original dispatch inventory](evidence/2026-11-18/github-675177f-started.json)
Both original GitHub jobs passed all 20 checks using Compose 2.38.2. The
unchanged reports match their artifact digests, and all 12 source hashes in
each report match the candidate. PostgreSQL reported 57 forced-RLS tenant
tables on each architecture.
[Native x64 and ARM64 results](evidence/2026-11-18/github-675177f-compose-native.json)
The original `0f77078` campaign has 18 terminal jobs across six workflows,
with 16 passes and the two retained Compose failures. Five workflows at
`675177f` have 10 terminal passes. The main CI workflows and the latter JVM
workflow were still active at these checkpoints.
[Original terminal families](evidence/2026-11-18/github-0f77078-original-terminal-families.json)
[Repaired candidate terminal families](evidence/2026-11-18/github-675177f-original-terminal-families.json)
The original `0f77078` campaign has now closed with 22 passes and six failures.
It retains both Compose render failures, three source lint failures, and the
original x64 stock NuGet option-parser refusal after 492 assertions.
[Complete original outcomes](evidence/2026-11-18/github-0f77078-original-completed.json)
The original mixed-event `675177f` campaign closed with 24 passes, three
retained source-lint failures and one cancelled macOS fuzz job. Both Compose
jobs passed. GitHub lists the cancelled job with no steps or downloadable log.
[Complete repaired-candidate outcomes](evidence/2026-11-18/github-675177f-original-completed.json)
The authorized push of `b88d397` selected six baseline workflows and the
native Linux archive lane. It includes the audited console, campaign lint
repair and pinned stock NuGet credential handling.
[Original GitHub run inventory](evidence/2026-11-18/github-b88d397-started.json)
The two original `b88d397` Linux installer jobs both passed. Each hosted
archive matched its independently built local counterpart. Eight original
jobs at `22f2cec` and 18 at `08436af` also reached terminal passes across
the observed families. Their main CI campaigns remain separate.
[Current native installer](evidence/2026-11-18/github-b88d397-linux-install-native.json)
[Helm candidate terminal families](evidence/2026-11-18/github-22f2cec-original-terminal-families.json)
[Installer candidate terminal families](evidence/2026-11-18/github-08436af-original-terminal-families.json)
The whole original `22f2cec` campaign closed with 15 passes and three source
lint failures. Its 72 safe reports retain the individual job outcomes.
[Complete Helm-candidate campaign](evidence/2026-11-18/github-22f2cec-original-completed.json)
The full original `08436af` campaign closed with 25 passes and three earlier
source-lint failures. On exact `b88d397`, all three original platform source
jobs passed build, unit, race, lint, byte-for-byte console rebuild and the
unchanged npm audit. Each audit reported zero vulnerabilities.
[Complete installer-candidate campaign](evidence/2026-11-18/github-08436af-original-completed.json)
[Native source audits](evidence/2026-11-18/github-b88d397-native-source-audits.json)

On `b88d397`, native macOS ARM64 stock NuGet completed the publish, unlist,
relist, isolation and restart checks against a fresh real database. The
selected profile stopped after 282 assertions at the existing case 46 raw
SDK metadata mismatch. The original x64 option-parser failure remains in
its original campaign.
[Native NuGet mutation replay](evidence/2026-11-18/nuget-b88d397-native-mutation-replay.json)

At `b910da7`, two builds produced identical local binary archives for Linux
x64 and ARM64. Independent inspection matched all four ELF machines and
manifest digests. Both extracted ARM64 binaries reached their help paths in
containers with networking disabled. The offline verifier checks the archive
against an independently supplied checksum, then checks the enclosed binary
identities without extraction. `make packaging` still fails pending the
complete release and disconnected installation requirements.
[Linux assembly evidence](evidence/2026-11-18/linux-candidates-b910da7-local.json)
At `5fd3edd`, an external OpenSSL Ed25519 test verified canonical `SHA256SUMS`
and both enclosed Linux archives. The wrong public key, changed checksum list
and changed archive were refused. Production signing authority and release
approval remain open.
[External signature evidence](evidence/2026-11-18/linux-candidate-signed-checksums-5fd3edd.json)

At `f2bc59e`, both Linux archives produced byte-identical SPDX and CycloneDX
inventories across two generations. All four documents passed their published
schemas. Each inventory describes 19 components and 26 relationships. The
executable digests and linked Go modules were matched independently.
Image, operating-system, vulnerability and release qualification remain open.
[Linux archive SBOM evidence](evidence/2026-11-18/linux-sbom-f2bc59e.json)

The Linux installer verifies the separately trusted compressed digest and the
native architecture before publishing both executable files and their manifest
in an owner-only directory. Its first isolated test stopped on administratively
down kernel tunnel devices. The corrected network check accepted the isolated
target and refused the test bridge with an active Ethernet device.
[Original isolation check](evidence/2026-11-18/linux-install-36d9db1-network-first-failure.json)
The exact `08436af` ARM64 Linux replay passed all 12 checks in a nonroot
container with networking disabled. Both installed binaries ran, their digests
matched the archive, and the installer refused changed checksums, the other
architecture and unsafe destinations. Both original GitHub jobs passed all
12 checks. Each report matched 10 source hashes, and each hosted archive
matched the local archive byte-for-byte.
[Local ARM64 result](evidence/2026-11-18/linux-install-08436af-arm64-local.json)
[Hosted x64 and ARM64 results](evidence/2026-11-18/github-08436af-linux-install-native.json)

On ARM64 at `f2bc59e`, the disconnected registry fixture checked a signed
manifest against a separately pinned public key and refused a changed
manifest. The native archive installed in the loopback-only target. Stock npm
published over trusted TLS, exact policy approval permitted installation and
the registry and worker preserved the approved bytes after restart. The run
used already supplied container dependencies. Installing the complete
distribution bundle on a fresh disconnected machine remains open.
[Disconnected target evidence](evidence/2026-11-18/linux-disconnected-stack-f2bc59e-arm64.json)

The repaired `e4adc19` ARM64 media authenticated 17 members, including both
saved runtime images. It refused an incorrect trust digest and a changed
image. Both exact image IDs returned after importing the saved archives into
the local Docker engine. The imported containers and stock npm passed
17 runtime checks and ten media and deployment controls. The registry
image's two executable digests independently matched the native archive.
Preinstalled operator tooling, x64 runtime, scanner import and production
recovery still need their respective qualification.
[Imported-media result](evidence/2026-11-18/linux-offline-media-e4adc19-arm64.json)

The checked-in signed-media harness at `0fa3dd8` passed all 17 runtime
checks and ten media controls on a local native Linux ARM64 Docker engine.
The original summary independently matched all 27 source hashes. This
replay used preinstalled operator tooling and a disposable signing key.
[Local signed-media replay](evidence/2026-11-18/offline-media-0fa3dd8-arm64-local.json)

The first hosted x64 and ARM64 signed-media jobs stopped at image inspection.
Their Docker 28.0.4 CLI rejected the platform flag before the runtime replay.
The correction validates the inspected image digest and Linux architecture
and keeps platform selection on image save and load.
[Original hosted failures](evidence/2026-11-18/github-e4b1408-offline-media-original-failures.json)
The local Docker API 1.48 replay at `43dc8f4` then reached image import. It
showed that the pinned index, loaded manifest and native image configuration
have distinct digests. The replay now reads the native configuration from the
saved archive and compares it with a fresh platform-filtered export after load.
[Original post-import identity failure](evidence/2026-11-18/offline-media-43dc8f4-api148-first-failure.json)
The corrected `27b33f9` candidate passed all 27 checks on the local ARM64
engine through Docker API 1.48. Each re-export matched the configuration
digest in the signed manifest. The unchanged report matches all 27 source
hashes and records 57 forced-RLS tables on the imported database.
[Local Docker API 1.48 replay](evidence/2026-11-18/offline-media-27b33f9-api148-arm64.json)
The authorized `12b04b6` push selected the corrected native signed-media
workflow, the Windows CLI qualification and six baseline workflows.
[Original GitHub run inventory](evidence/2026-11-18/github-12b04b6-started.json)
Both hosted `12b04b6` media jobs passed image import and stopped at database
readiness. A separate isolated probe confirmed the PostgreSQL user cannot read
a runner-owned SQL file at mode 0600 and can read the staged copy at 0444.
The fixture verifies the signed SQL bytes before staging and checks readability
as the image user. It reports bounded container state if readiness fails.
[Original database readiness failures](evidence/2026-11-18/github-12b04b6-offline-media-readiness-failures.json)
On exact `79a6aba`, the local ARM64 Docker API 1.48 replay verified the
staged SQL as the nonroot PostgreSQL image user and passed all 27 checks.
The original hosted Windows x64 and ARM64 jobs at `12b04b6` also passed all
15 functions each, with 23 source hashes independently matched per job.
[Local signed SQL replay](evidence/2026-11-18/offline-media-79a6aba-arm64.json)
[Native Windows results](evidence/2026-11-18/github-12b04b6-windows-native.json)
Both original hosted `4821316` jobs completed the signed-media replay on
Docker 28.0.4. Each passed 17 runtime checks and ten media controls.
The original safe reports matched 27 exact source hashes per architecture.
Both imported registries preserved approved npm bytes across restart.
[Native signed-media x64 and ARM64 evidence](evidence/2026-11-18/github-4821316-offline-media-native.json)

The hosted repository manifest commands plan creation and surface drift,
require approval bound to the registry and tenant, and import existing hosted
configuration. Native `12b04b6` passed 19 checks with PostgreSQL 16.15 and
stock npm 11.16.0, including one journaled creation under concurrent requests,
tenant isolation and exact approved package bytes after restart. The current
commands cover hosted repository creation and import. Wider declarative
coverage remains open.
[Native repository manifest result](evidence/2026-11-18/repository-manifest-12b04b6-native.json)
At exact `5429b9a`, stock Terraform 1.17.2 and OpenTofu 1.13.9 each passed
nine hosted repository provider checks against real PostgreSQL 16.15.
The saved plans refused a changed authority, competing creation required
explicit import, and refresh exposed retained suspension. A destroy plan
left the repository in place. The provider currently manages hosted creation
and import. Additional resources and release distribution remain open.
[Native Terraform and OpenTofu evidence](evidence/2026-11-18/terraform-provider-5429b9a-native.json)
The original `3639a74` native x64 and ARM64 provider jobs each passed 38
checks on PostgreSQL 16.15, including the 18 stock infrastructure client
checks. Their unchanged artifacts and all 20 source hashes per report were
independently verified. The earlier `e4b1408` campaign closed with 28 passes
and two original media failures across eight workflows.
[Native Linux Terraform and OpenTofu evidence](evidence/2026-11-18/github-3639a74-terraform-provider-native.json)
[Original 3639a74 campaign inventory](evidence/2026-11-18/github-3639a74-started.json)
[Original e4b1408 campaign](evidence/2026-11-18/github-e4b1408-original-completed.json)

The standalone MCP adapter at `2b1ec79` passed 16 scoped checks with the
official SDK over stdio, using MCP 2026-07-28 against real PostgreSQL 16.15.
The fixture checked tenant and repository grants, pending artifact denial,
the exact approved digest after restart, and current credential revocation.
The five tools expose bounded read-only registry metadata after explicit
local operator consent. Further evidence resources and native hosts remain
open.
[Native MCP evidence](evidence/2026-11-18/mcp-2b1ec79-native.json)

The opt-in HTTPS metrics endpoint at `a79d016` passed eight scoped checks
with stock Prometheus 3.16.0, npm and real PostgreSQL 16.15. Two original
scrapes recorded publication, grant denial and approved download after
restart. Both parse with stock `promtool`. Scrapes use a separate operator
credential and fixed labels. Wider observability and collector qualification
remain open.
[Native Prometheus evidence](evidence/2026-11-18/metrics-a79d016-native.json)

Exact source `6c4d583` pinned the Compose and signed-media PostgreSQL image
to 16.16. Both original Linux architectures passed 20 Compose checks and
27 media checks. The same candidate passed 38 provider checks per architecture.
The provider runners recorded PostgreSQL 16.16 on x64 and 16.15 on ARM64.
An independent local ARM64 replay passed the media and provider profiles on
16.16. Earlier source failures remain recorded separately.
[Hosted PostgreSQL evidence](evidence/2026-11-18/github-6c4d583-postgres-16.16-native.json)
[Local PostgreSQL evidence](evidence/2026-11-18/postgres-16.16-6c4d583-native.json)

Stock Cargo 1.100.0 passed 22 hosted checks at `a39c952` on macOS ARM64 with
PostgreSQL 16.16. A separately granted writer published two related crates.
The registry refused changed bytes, coordinate aliases, a short frame and
both write operations after revocation. A fresh resolution refused a yanked
version while a pinned lockfile still retrieved the exact approved bytes.
Unyank restored the original index after restart. Explicit retained-reference
restoration recovered the same index and archive. The earlier `61b2e8a` native Linux x64 and
ARM64 jobs each passed 11 scoped Cargo checks on installed PostgreSQL 16.15.
Stock Cargo search at `35c3708` passed four additional native macOS ARM64
checks across two real versions. It hid the pending version, returned the
newer version after approval, and fell back to the earlier version when the
newer version was yanked. The current schema 19 Cargo candidate `fa6b4f7`
passed 32 stock checks, including six ownership checks, on macOS ARM64 with
PostgreSQL 16.16. Its 59 tenant tables all enforce forced RLS. The later
`910359d` replay passed six additional checks for a crate actually published
on schema 18. The upgrade retained all 18 prior receipts, the original index,
and the journal checkpoint. After explicit ownership adoption, stock Cargo
fetched the original archive. Both earlier `51b0953` native Linux jobs
passed all 22 expanded Cargo checks against their installed PostgreSQL 16.15.
Both original `d2ee434` Linux architectures passed 32 stock Cargo and 19
declarative checks on schema 19 with 32 independently matched source hashes
each. The x64 runner used PostgreSQL 16.16. The ARM64 runner used 16.15.
Both original Compose and signed-media jobs independently asserted PostgreSQL
16.16 on each architecture. This checkpoint retains eight original jobs across
Cargo, Compose, signed media and the provider.
[Native Cargo ownership evidence](evidence/2026-11-19/cargo-fa6b4f7-ownership-native.json)
[Stock Cargo historical adoption evidence](evidence/2026-11-19/cargo-910359d-historical-adoption-native.json)
[Original expanded Linux Cargo evidence](evidence/2026-11-19/github-51b0953-cargo-expanded-native.json)
[Original schema 19 Linux evidence](evidence/2026-11-19/github-d2ee434-schema19-native.json)

Exact source `139041d` passed nine new read-only group journeys with stock
Cargo 1.100.0 and PostgreSQL 16.16 on macOS ARM64. The first source that
retains a crate controls its whole namespace. Current member grants and the
group review policy apply. Two independent PostgreSQL cases exercised the
last source check before delivery when a new preferred source appeared.
Both original `c55ccda` Linux architectures passed all 41 Cargo and 19
declarative checks. Each report binds 36 source files. The broader campaign
retains 32 logs and 84 reports across 33 jobs. It ended with 30 passes, two
console inventory fixture failures and one unassigned macOS cancellation.
[Native hosted group evidence](evidence/2026-11-19/cargo-139041d-groups-native.json)
[Original Linux group evidence](evidence/2026-11-19/github-c55ccda-cargo-groups-native.json)
[Original group campaign](evidence/2026-11-19/github-c55ccda-original-completed.json)

Two original general PostgreSQL jobs at `d2ee434` failed the same console
session assertion. The fixture expected the pre-Cargo format list after it
disabled OCI. The repair includes Cargo and keeps the existing credential and
adapter checks. The exact `04e2ba0` console test passed with isolated PostgreSQL
16.16. The original campaign retains all 39 logs, 90 reports and three transfer
records across 12 workflows. It ended with 37 passed jobs and two failures.
[Original console fixture failures](evidence/2026-11-19/github-d2ee434-console-format-inventory-failure.json)
[Original completed schema 19 campaign](evidence/2026-11-19/github-d2ee434-original-completed.json)

The sparse proxy stages checksummed and manifest-validated archives under an
explicit source revision, then applies current tenant policy. The first
`4a5c542` replay passed 41 hosted and group checks. Its proxy fixture reached
the unencrypted IPv6 origin when it used `localhost` for the TLS registry.
The fixture now uses separate literal IPv4 and IPv6 authorities. Stock Cargo
packages the origin's dependency root for that exact upstream URL.
[Original proxy fixture failure](evidence/2026-11-19/cargo-4a5c542-ipv6-fixture-failure.json)

Exact `04e2ba0` passed 14 proxy checks with stock Cargo 1.100.0 and
PostgreSQL 16.16 on macOS ARM64, plus all 41 hosted and group checks and 19
declarative checks. Stock Cargo fetched both exact archives after restart
during an upstream outage. Current local review withheld both discovery and
byte delivery. A changed digest for the same source revision was refused.
[Native proxy and console evidence](evidence/2026-11-19/cargo-04e2ba0-proxy-native.json)

Both original `ab6e559` Linux architectures passed that 14-check proxy profile
and all 60 hosted, group and declarative checks. Each job binds 45 source
hashes and installed PostgreSQL 16.15. The later exact `a2b2283` macOS ARM64
replay passed 23 proxy and 60 existing checks on PostgreSQL 16.16. It covered
bounded stale serving during a transient outage, refusal on a changed pin,
an interrupted response, six readers sharing one cold transfer, and a new
source revision that replaced bytes only after a new local digest decision.
[Original native Linux proxy evidence](evidence/2026-11-19/github-ab6e559-cargo-proxy-native.json)
[Expanded native Cargo evidence](evidence/2026-11-19/cargo-a2b2283-expanded-proxy-native.json)

The exact `2833181` candidate passed 71 Cargo checks and 19 declarative
checks on macOS ARM64 with PostgreSQL 16.16. Seven new mixed-group checks
covered an authenticated sparse proxy and hosted members. A source may yield
after a current absence if it has never retained the crate. A withdrawn or
unavailable preferred source fences lower copies. An independent PostgreSQL
test proved that a newly present source invalidates an earlier lower-source
selection before headers. All four bounded Cargo parser fuzz targets passed.
Both original `383b444` Linux architectures passed the same 71 Cargo and 19
declarative checks with installed PostgreSQL 16.15 and 46 matched source hashes.
[Native mixed Cargo group and parser evidence](evidence/2026-11-19/cargo-2833181-mixed-native.json)
[Original Linux mixed group evidence](evidence/2026-11-19/github-383b444-cargo-mixed-native.json)

The exact `2af9921` candidate passed 78 stock Cargo and 19 declarative checks
on macOS ARM64 with PostgreSQL 16.16. Seven new search checks cover cached
proxy and group releases. Search uses local state and follows source order,
review, yanks and current grants. It returns the selected crate's packaged
description when available. Both original `f65b296` Linux architectures
passed the same 78 Cargo and 19 declarative checks with PostgreSQL 16.15.
Each report matched 46 source hashes. The exact `f21dc28` macOS ARM64
candidate passed 80 Cargo and 19 declarative checks. Two independent tenants
used identical group, repository and crate coordinates and received their
own archive bytes and search descriptions. Both original `ee1e955` Linux
architectures passed the same 80 Cargo and 19 declarative checks. Uncached
upstream search, legacy Git discovery, replication and broader scale remain
open.
[Native Cargo proxy and group search evidence](evidence/2026-11-19/cargo-2af9921-search-native.json)
[Original Linux Cargo search evidence](evidence/2026-11-19/github-f65b296-cargo-search-native.json)
[Original workflow inventory](evidence/2026-11-19/github-f65b296-started.json)
[Native cross-tenant evidence](evidence/2026-11-19/cargo-f21dc28-tenants-native.json)
[Original Linux cross-tenant evidence](evidence/2026-11-19/github-ee1e955-cargo-tenants-native.json)

The same `f21dc28` macOS ARM64 candidate passed six checks against the public
crates.io sparse index and its separate HTTPS CDN. Stock Cargo fetched the
exact `itoa 1.0.15` archive pinned by the upstream index. A fresh Cargo home
received the stored archive after registry restart, and grant revocation
denied further access. The optional dependency remained disabled.
[Public sparse registry evidence](evidence/2026-11-19/cargo-f21dc28-public-sparse-native.json)

The checked-in `d2727c7` fixture passed nine public-origin checks on macOS
ARM64 and PostgreSQL 16.16. Stock Cargo resolved `form_urlencoded 1.2.1` and
its required `percent-encoding 2.3.1` dependency. Both original archive
digests matched the official index before and after restart, and stock
Cargo recorded the dependency edge and digests in its lockfile.
[Public dependency graph evidence](evidence/2026-11-19/cargo-d2727c7-public-graph-native.json)

The exact `3917c48` fixture passed 11 public-origin checks. Stock Cargo
created a lockfile against canonical crates.io. A fresh Cargo home then
fetched both identical archives through the authenticated cratectl sparse
replacement and left the lockfile byte-for-byte unchanged.
[Canonical lockfile replacement evidence](evidence/2026-11-19/cargo-3917c48-source-replacement-native.json)

GitHub selected the separate public Cargo lane for both Linux architectures
at `9b70578`. The initial run inventory binds that lane and eight other
first-attempt workflows to the exact commit.
[Original workflow inventory](evidence/2026-11-19/github-9b70578-started.json)
Both original public Cargo jobs failed during initial dependency resolution.
Both original `56a9d40` Linux jobs subsequently passed all 110 selected
checks, including 11 public-origin checks. They matched 49 source hashes
each and verified both public archives and the unchanged canonical
lockfile with PostgreSQL 16.15. The first failure's cause remains open.
[Original Linux public Cargo failure](evidence/2026-11-19/github-9b70578-public-cargo-first-failure.json)
[Native Linux public Cargo replacement evidence](evidence/2026-11-19/github-56a9d40-cargo-public-replacement-native.json)

The complete original `9b70578` campaign retained 28 successes, three
failures and one cancelled macOS job that received no runner. The Linux
x64 stock-client suite stopped while Maven resolved Deploy Plugin 3.1.4.
The other two failures came from the first public Cargo profile.
[Original campaign and 78 retained reports](evidence/2026-11-19/github-9b70578-original-completed.json)
[Original Maven resolution failure](evidence/2026-11-19/github-9b70578-original-main-client-failure.json)

The exact `1fcfc66` candidate adds hosted name search through stock npm 11.16.0.
Nine checks passed on macOS ARM64 with PostgreSQL 16.16. They cover current
review decisions and tags, two tenants at the same coordinate, grant
revocation, retirement and exact-byte recovery after restart. The separate
HTTP integration test covered page offsets and the metadata budget.
[Hosted npm search evidence](evidence/2026-11-19/npm-1fcfc66-hosted-search-native.json)

`e2eb432` passed another nine stock npm checks for cached proxy and mixed
group search on macOS ARM64 with PostgreSQL 16.16. The fixture verified
archive-derived descriptions, preferred-source fencing, current proxy
absence, grant changes and restart without an upstream search request.
Three real PostgreSQL integration tests and the build, unit, race and lint
gates passed. Both original `8ddda89` Linux jobs passed the same 18 stock
search and 19 declarative checks with npm 10.9.9. They matched 26 source
hashes per architecture. PostgreSQL 16.16 ran on x64 and 16.15 on ARM64.
[Cached npm search evidence](evidence/2026-11-19/npm-e2eb432-cached-search-native.json)
[Original Linux npm search evidence](evidence/2026-11-19/github-8ddda89-npm-search-native.json)

`c583ad5` passed eight stock hosted Python search and 19 declarative checks
on macOS ARM64 with PostgreSQL 16.16. Stock pip and Twine exercised
archive-derived summaries, PEP 440 ordering, yanks, tenant isolation,
repository grants and exact wheel recovery after restart. The real
PostgreSQL HTTP check and source, race and lint gates passed.
[Hosted Python search evidence](evidence/2026-11-19/python-c583ad5-hosted-search-native.json)

The exact `6efab30` macOS ARM64 candidate passed all 146 combined checks,
including eight hosted and ten cached Python search checks with pip 26.1.2,
Twine 7.0.0 and PostgreSQL 16.16. Cached search exercised current source
authority, exact wheel metadata, ordered group collisions, review, yanks,
grant changes and restart with zero upstream search requests. Five real
PostgreSQL integration tests and the build, unit, race and lint gates passed.
[Combined native search evidence](evidence/2026-11-19/python-6efab30-cached-search-native.json)

Both original `9877dd9` native Linux jobs passed all 37 checks with pip
26.1.2, Twine 7.0.0 and PostgreSQL 16.15. The two architecture reports
matched 28 exact source files each. Uncached discovery, alternate Python
clients and larger workloads remain open.
[Original Linux Python evidence](evidence/2026-11-19/github-9877dd9-python-search-native.json)

`8c9915c` passed nine stock ORAS 1.3.6 catalog checks and 19 declarative
checks on macOS ARM64 with PostgreSQL 16.16 and trusted TLS. Hosted
discovery follows lexical continuation links, filters current grants and
graph review, and preserves tenant-specific exact pulls after restart.
The real-database catalog test and the build, unit, race and lint gates
passed. Both original `586eb5d` Linux x64 and ARM64 jobs passed all 28 checks
with ORAS 1.3.6 and PostgreSQL 16.16. Each matched 27 exact source files.
Cached proxy and group discovery retain separate qualification.
[Native hosted OCI catalog evidence](evidence/2026-11-19/oci-8c9915c-hosted-catalog-native.json)
[Original Linux OCI catalog evidence](evidence/2026-11-19/github-586eb5d-oci-hosted-catalog-native.json)

`9f9b558` passed 35 combined native checks on macOS ARM64, including seven
cached ORAS catalog checks. Cold, invalidated and denied graphs were omitted
with zero source requests during catalog listing. An explicit exact-byte
pull restored a fresh catalog entry. Both PostgreSQL catalog regressions and
the unit, race and lint gates passed. Ordered group and Linux cached
catalogs retain separate qualification.
[Native cached OCI catalog evidence](evidence/2026-11-19/oci-9f9b558-cached-catalog-native.json)

`79323c2` passed all 42 combined native checks on macOS ARM64, including
seven ordered-group catalog checks. The stock ORAS fixture exercised
selected member grants, namespace ownership, exact lower-member delivery
and preferred proxy absence without a source request during listing. All
three real PostgreSQL catalog tests and the build, unit, race and lint gates
passed. Both original `7295441` Linux jobs passed the same 42-check profile
with stock ORAS 1.3.6 and PostgreSQL 16.15. Each matched 34 exact source files.
[Native ordered OCI catalog evidence](evidence/2026-11-19/oci-79323c2-ordered-catalog-native.json)
[Original Linux ordered OCI catalog evidence](evidence/2026-11-19/github-7295441-oci-ordered-catalog-native.json)

`0cba518` passed eight stock Apache Maven Indexer Reader 7.1.6 checks and
19 declarative checks on macOS ARM64 with PostgreSQL 16.16. The full hosted
index covered exact release JAR and POM admission, two independent tenants
at the same coordinates, restart and grant revocation. The real PostgreSQL
index regression and the build, unit, race and lint gates passed. Both
original `541ea5d` Linux jobs passed all 27 hosted checks with PostgreSQL
16.15 and matched 20 exact source files per architecture.
[Native Maven repository index evidence](evidence/2026-11-19/maven-0cba518-hosted-index-native.json)
[Original Linux hosted Maven index evidence](evidence/2026-11-19/github-541ea5d-maven-hosted-index-native.json)

`8bc2ea1` passed 34 combined native checks on macOS ARM64, including seven
cached Maven index checks. A controlled origin served exact JAR and POM
bytes with SHA-256 sidecars. Indexing made zero origin requests and required
current receipts for both files. Invalidation, policy, explicit revalidation
and restart were exercised. Both real PostgreSQL index tests and the build,
unit, race and lint gates passed.
[Native cached Maven index evidence](evidence/2026-11-19/maven-8bc2ea1-cached-index-native.json)

`769a2b6` passed 41 combined native checks on macOS ARM64, including
seven ordered-group checks with stock Apache Maven Indexer Reader. An exact
JAR and its POM came from separate selected hosted members after current
absence receipts permitted fallback from the preferred proxy. Group grants
and invalidation affected discovery without an origin request during index
reads. Three PostgreSQL regressions and all four source gates passed.
[Native ordered Maven index evidence](evidence/2026-11-19/maven-769a2b6-ordered-index-native.json)
Both original `df7a07a` Linux jobs passed the same 41 scoped checks with
PostgreSQL 16.15 and matched 26 exact source files per architecture.
[Original Linux ordered Maven index reports](evidence/2026-11-19/github-df7a07a-maven-ordered-index-native.json)

`fada553` passed 30 stock .NET SDK 10.0.403 proxy checks on macOS ARM64 with
PostgreSQL 16.16. The explicit flat-container proxy verified SHA-512 sidecars,
served exact application and transitive dependency bytes, and applied current
digest review. The warm restore after restart made zero origin requests. The
named PostgreSQL regressions and the build, unit, race and lint gates passed.
The native fixture used isolated loopback HTTP.
[Native NuGet flat-container proxy evidence](evidence/2026-11-19/nuget-fada553-flat-proxy-native.json)
Both original `2029b26` Linux jobs passed 30 stock NuGet proxy checks with
PostgreSQL 16.15. Each matched 23 exact source files and confirmed all 59
tenant tables use forced RLS under the restricted runtime role.
[Original Linux NuGet proxy reports](evidence/2026-11-19/github-2029b26-nuget-flat-proxy-native.json)

`3dd94c0` passed 69 combined stock NuGet assertions on macOS ARM64 with
PostgreSQL 16.16. The 13 service-index checks covered separate credentials,
exact cache fills, address-change fencing before download, recovery and a
warm restart without origin traffic. The named PostgreSQL regressions and
all four source gates passed.
[Native NuGet service-index evidence](evidence/2026-11-19/nuget-3dd94c0-service-index-native.json)

`6992962` passed 22 stock NuGet assertions using the real NuGet.org service
index and Polly plus Polly.Core 8.5.2. On macOS ARM64 with PostgreSQL 16.16,
fresh isolated restores preserved an unchanged stock lockfile and independently
pinned package ZIPs through restart. Current review revocation blocked a
fresh locked restore. The original signed-archive hash comparison failure is
retained alongside the corrected replay.
[Public NuGet lockfile evidence](evidence/2026-11-19/nuget-6992962-public-lockfile-native.json)
Both original `0d5908c` Linux jobs passed the same 22 public-origin checks
with PostgreSQL 16.15 and matched 24 exact source files per architecture.
[Original Linux public NuGet lockfile reports](evidence/2026-11-19/github-0d5908c-nuget-public-lockfile-native.json)
[Selected original NuGet workflows](evidence/2026-11-19/github-0d5908c-started.json)

`6c72ee0` passed 26 ordered NuGet group assertions alongside the 30 stock
proxy assertions on macOS ARM64 with PostgreSQL 16.16. Stock .NET restored
the preferred proxy's exact application and a lower hosted dependency after
current preferred absence. The same group enforced exact review. An explicit
package owner restored the different lower application bytes. Warm restores
made zero source requests after restart. The real PostgreSQL group regression
and the build, unit, race and lint gates passed.
[Native ordered NuGet group evidence](evidence/2026-11-19/nuget-6c72ee0-ordered-group-native.json)
[Original Linux proxy run inventory](evidence/2026-11-19/github-2029b26-started.json)
Both original `0d5908c` Linux jobs passed the combined 69-check flat proxy,
ordered group and service-index profile with PostgreSQL 16.15. Each report
matched 33 committed source files and confirmed the forced-RLS tenant tables.
[Original Linux combined NuGet reports](evidence/2026-11-19/github-0d5908c-nuget-combined-sources-native.json)

The original `0d5908c` campaign retained 29 successes and one Linux x64 SBT2
failure across eight workflows. The authenticated diagnostic recorded the
same Maven Central POM refusal observed at `541ea5d`.
[Original NuGet campaign outcomes](evidence/2026-11-19/github-0d5908c-original-completed.json)
[Original SBT2 failure for the NuGet candidate](evidence/2026-11-19/jvm-0d5908c-sbt2-amd64-bootstrap-first-failure.json)

An original `541ea5d` Linux x64 JVM job failed before the SBT2 fixture
bootstrap. Stock SBT 2.0.11 reported its pinned launcher POM as missing at
Maven Central. The separate hosted Maven index jobs passed.
[Original SBT2 bootstrap failure](evidence/2026-11-19/jvm-541ea5d-sbt2-amd64-bootstrap-first-failure.json)
The original `541ea5d` campaign closed with 29 passes and one SBT2 failure
across eight workflows. The terminal record retains 23 safe job summaries,
the selection summary and 42 underlying report records.
[Original Maven candidate outcomes](evidence/2026-11-19/github-541ea5d-original-completed.json)

`b730f7e` passed the real PostgreSQL 16.16 Debian hosted regression and the
build, unit, race and lint gates. The fixture covered plain and gzip control
intake, exact archive identity, current package policy, dependency metadata,
range reads, restart and isolated tenant bytes.
[Debian hosted intake evidence](evidence/2026-11-19/debian-b730f7e-hosted-intake-native.json)

`8cf32b9` passed the build, unit, race and lint gates and both real
PostgreSQL 16.16 Debian regressions. The release-binding test used a synthetic
OpenPGP envelope to exercise exact index hashes, by-hash reads, publication
ordering, expiry and current package policy. The native Linux APT workflow
uses GnuPG and stock APT for actual signature verification and dependency
download. Both original jobs stopped during stock `dpkg-deb` archive creation.
[Native Debian release-binding evidence](evidence/2026-11-19/debian-8cf32b9-release-binding-native.json)
[Original signed APT workflow inventory](evidence/2026-11-19/github-8cf32b9-started.json)

Both original Linux `c62c1bf` jobs passed 17 stock APT and 19 declarative
checks against PostgreSQL 16.15. APT 2.8.4 verified an external OpenPGP
signature, downloaded the exact application and dependency over TLS, and
repeated the download after restart. APT refused an untrusted key and a signed
view invalidated by policy. Each job matched 23 candidate source files.
[Original Linux flat APT reports](evidence/2026-11-19/github-c62c1bf-debian-flat-native.json)

Exact `37b2105` passed the build, test, race and lint gates and three Debian
regressions on PostgreSQL 16.16. It serves a named suite and component with
separate amd64 and arm64 indexes over shared architecture-independent packages.
The local test checks the signed-envelope shape and current index binding.
Both original Linux `420fb31` jobs passed 19 named-suite, 17 flat APT and 19
declarative checks with 24 matched source files per job. Stock APT selected
the native archive while the suite also published the other architecture and
its shared dependency.
[Named-suite PostgreSQL evidence](evidence/2026-11-19/debian-37b2105-named-suite-postgres.json)
[Original stock APT suite reports](evidence/2026-11-19/github-420fb31-debian-flat-and-suites-native.json)

Both original runtime jobs at `8cf32b9`, `c62c1bf` and `420fb31` failed because the
protected console session assertion expected the adapter list from before
APT. Exact `3993833` passed the corrected test against migrated PostgreSQL
16.16, including credential revocation and disabled adapters.
[Original console adapter assertion failure](evidence/2026-11-19/debian-8cf32b9-console-format-first-failure.json)
[Corrected APT console PostgreSQL result](evidence/2026-11-19/debian-3993833-console-adapter-postgres.json)
[Original initial APT campaign outcomes](evidence/2026-11-19/github-8cf32b9-original-completed.json)
[Original flat APT campaign outcomes](evidence/2026-11-19/github-c62c1bf-original-completed.json)
[Original named-suite campaign outcomes](evidence/2026-11-19/github-420fb31-original-completed.json)

Exact `4e15a9f` passed the build, test, race and lint gates and the hosted
Composer ZIP regression on PostgreSQL 16.16. Both original Linux jobs
passed 15 checks with Composer 2.11.2 and PHP 8.3.6, plus 19 declarative
checks on PostgreSQL 16.15. Each matched 21 exact source files. The pinned
client selected and installed the correct library dependency, retained the
lockfile unchanged after restart, and refused the denied locked archive.
[Hosted Composer PostgreSQL evidence](evidence/2026-11-19/composer-4e15a9f-hosted-zip-postgres.json)
[Original stock Composer reports](evidence/2026-11-19/github-4e15a9f-composer-hosted-zip-native.json)

Both original Linux `ff0f805` jobs passed 51 combined checks and matched
23 source files each with Composer 2.11.2, PHP 8.3.6 and PostgreSQL 16.15.
The group fetched the application and dependency from different hosted
members. Current review controlled access to the preferred archive despite
the presence of a reviewed copy with different bytes in a lower member.
[Original ordered Composer group reports](evidence/2026-11-19/github-ff0f805-composer-ordered-group-native.json)

Both original `ab8e5cf` jobs passed 61 checks with the same stock toolchain
and 23 matched source files per job. Stock Composer loaded the separate
development index, installed a numbered prerelease and an independent
development graph, then reinstalled the development lock after restart.
[Original Composer development and prerelease reports](evidence/2026-11-19/github-ab8e5cf-composer-development-versions-native.json)

The original `ab8e5cf` SBT2 Linux x64 job reproduced the bootstrap symptom
recorded at `541ea5d` and `0d5908c`. Stock SBT 2.0.11 reported its Maven
Central POM as missing and exited 1. The private diagnostic identified the
command failure. The original HTTP response and root cause remain unknown.
[Authorized SBT2 diagnostic finding](evidence/2026-11-19/jvm-ab8e5cf-sbt2-amd64-bootstrap-first-failure.json)

The original `08ab66c` Linux x64 SBT1 job failed during its stock JVM client
replay. The other seven JVM jobs passed. The retained step result leaves
the failing command and cause open.
[Original SBT1 job result](evidence/2026-11-19/github-08ab66c-jvm-sbt1-x64-terminal.json)

The original `0835d8f` JVM run reports success for all eight Linux Gradle,
Ivy, SBT1 and SBT2 jobs. Each required stock-client step and report upload
completed on the original attempt. GitHub artifact metadata names and
digests match the eight jobs. This is a metadata result; the job logs and
report bytes have not been independently checked against source.
[Original JVM job metadata](evidence/2026-12-01/github-0835d8f-jvm-metadata.json)

Exact `60cd693` passed nine Composer and NuGet regressions on PostgreSQL
16.16 and the build, test, race and lint gates. Composer proxy discovery
and byte retrieval use separate configured credentials and require the
upstream archive's SHA-256. The hosted lifecycle regression required the
retained exact ZIP before restoration and preserved package bytes after
restart. Both original `55ccc7c` Linux jobs passed 73 total checks and
matched 33 source files per job. The stock proxy fixture used two scoped
upstream credentials and a digest-bound catalog. Composer reinstalled the
unchanged lock after restart with the origin offline and made zero new
upstream requests. A denied digest and an unapproved archive address
stopped the corresponding transfer.
[Composer proxy and lifecycle PostgreSQL evidence](evidence/2026-11-19/composer-60cd693-checksum-proxy-postgres.json)
[Original stock Composer proxy reports](evidence/2026-11-19/github-55ccc7c-composer-checksum-proxy-native.json)

Both original `08457df` Linux jobs passed 79 checks and matched 37 source
files each. Stock Composer 2.11.2 searched the hosted channel by name and
description and exercised the name-only and type filters. It received only
authorized package names before and after restart. The x64 runner used
PostgreSQL 16.16 and the ARM64 runner used 16.15.
[Original hosted Composer search reports](evidence/2026-11-19/github-08457df-composer-hosted-discovery-native.json)

Both original `08ab66c` Linux jobs passed 85 checks and matched 40 source
files each. Stock Composer 2.11.2 kept the approved ZIP downloadable during
preview, refused its lockfile after retirement, and reinstalled the same
archive after verified restoration and restart. Both used PostgreSQL 16.15.
[Original Composer lifecycle reports](evidence/2026-11-19/github-08ab66c-composer-retained-lifecycle-native.json)

`5b86b01` passed the hosted Conda PostgreSQL regression and the build, test,
race and lint gates. Exact `85fcca5` passed 11 stock micromamba 2.9.0 checks
and 19 declarative checks on macOS ARM64 with PostgreSQL 16.16. It selected
an exact native archive and noarch dependency, then linked both inert
packages from a fresh cache after restart. The stock client refused the
graph once both compatible dependency builds were denied. Both original
Linux jobs passed the same 30 checks with PostgreSQL 16.15. Each matched
21 source files and selected its native archive plus the portable dependency.
[Conda product source and PostgreSQL evidence](evidence/2026-11-19/conda-5b86b01-hosted-postgres.json)
[Stock micromamba native result and first failures](evidence/2026-11-19/conda-85fcca5-hosted-micromamba-native.json)
[Original Linux Conda reports](evidence/2026-11-19/github-85fcca5-conda-hosted-micromamba-native.json)
[Original Conda workflow inventory](evidence/2026-11-19/github-85fcca5-started.json)

Exact `826cb8c` passed 40 combined checks on macOS ARM64 with stock
micromamba 2.9.0 and PostgreSQL 16.16. The 10 ordered-group checks used
an authenticated pinned channel root to select exact native and `noarch`
archives from separate hosted members. A fresh client installed both inert
packages after restart. Preferred ownership fenced the lower build, current
denial stopped the solve, and revoking a source grant stopped metadata and
download. Real PostgreSQL also exercised explicit ownership, retained name
ownership after deletion, and the transfer fence after byte verification.
[Exact Conda group result](evidence/2026-11-21/conda-826cb8c-ordered-group-native.json)

Both original `826cb8c` Linux jobs passed the 40-check group profile with
stock micromamba 2.9.0 and PostgreSQL 16.16. Each report matched 26 exact
source files and selected its native archive and portable dependency
through the authenticated group endpoint.
[Original Linux Conda group reports](evidence/2026-12-01/github-826cb8c-conda-group-native.json)

Exact `5d07270` passed 48 checks with stock micromamba 2.9.0 and
PostgreSQL 16.16 on macOS ARM64. Hosted repodata kept the original
`.conda` and `.tar.bz2` archives in separate native buckets. Micromamba
selected the two modern archives, installed their exact bytes after
restart, fell back to the approved legacy dependency after modern digest
denial, and refused the graph when both dependency archives were denied.
Real PostgreSQL separately verified modern hosted and group byte reads,
ranges, and the group snapshot fence after a review change. The native
Linux workflow includes the modern profile on x64 and ARM64.
[Exact modern Conda result](evidence/2026-11-21/conda-5d07270-modern-native.json)

Both original `dfd629b` Linux jobs passed the 48-check profile with
stock micromamba 2.9.0 and PostgreSQL 16.16. Each report matched 41 exact
source files. Stock clients installed the selected modern native and
portable archives after restart, used the approved legacy dependency after
modern denial, and refused the graph after both dependency archives were
denied. Modern packages through the group endpoint have direct PostgreSQL
coverage and still need stock client qualification.
[Original Linux modern Conda reports](evidence/2026-12-01/github-dfd629b-conda-modern-native.json)

Exact `7c51914` passed 55 scoped checks on macOS ARM64 with stock
micromamba 2.9.0 and PostgreSQL 16.16. Seven new checks installed modern
application and portable dependency archives from separate hosted members
through one pinned group channel. A fresh client fetched and linked the
exact bytes after restart. Current denial invalidated the old snapshot,
kept a lower collision hidden, and made the new solve fail. Both original
Linux architectures now include this profile and remain to be qualified.
[Exact modern Conda group result](evidence/2026-12-01/conda-7c51914-modern-group-native.json)

Both original `0835d8f` Linux jobs passed the 55-check modern Conda group
profile with stock micromamba 2.9.0 and PostgreSQL 16.16. Each report
matched 42 exact source files. The x64 client selected `linux-64`; the
ARM64 client selected `linux-aarch64`. Both used the approved portable
dependency, linked the two original modern archives after restart, and
refused the graph after current denial of its owner.
[Original Linux modern Conda group reports](evidence/2026-12-01/github-0835d8f-conda-modern-group-native.json)

Exact `a3bba0f` added a regression that corrupts each inner Zstandard
checksum while keeping the outer ZIP valid. The archive inspector refused
both damaged packages in local normal and race tests. Both original Linux
Conda jobs passed their 55-check stock micromamba profile with PostgreSQL
16.16 and matched 42 exact source files per job. That workflow exercised
client consumption; the Go checksum test ran locally.
[Inner checksum regression](evidence/2026-12-01/conda-a3bba0f-inner-checksum.json)
[Original Linux source-matched reports](evidence/2026-12-01/github-a3bba0f-conda-modern-group-native.json)

Exact `8da8745` removed the fixture override that disabled micromamba's
compressed-index preference. Stock micromamba 2.9.0 reported its default
`repodata_use_zst=true` and passed the same 55 local hosted and group
checks with PostgreSQL 16.16 on macOS ARM64. Both original `0e8f7a5` Linux
x64 and ARM64 jobs passed the same 55-check fixture with the override absent,
PostgreSQL 16.16, and 42 exact source files matched per job. The original
reports do not record a compressed-index request or response; the fixture
served plain JSON indexes for that candidate. Exact `559b283` now serves
bounded Zstandard indexes for hosted, current, group and pinned channels.
On macOS ARM64, stock micromamba 2.9.0 passed 57 scoped checks with
PostgreSQL 16.16 and 44 exact source hashes. Direct bounded decompression
matched the governed JSON bytes; two real PostgreSQL route tests covered
authorization, source changes and stale snapshots. The client output did not
record its index URL. The new `go.mod` dependency selects unresolved strict
Go checksum-client jobs. The owner subsequently authorized pushing this
candidate with those failures retained. Proxy members, unrelated snapshot
changes and production workloads remain open.
[Default micromamba result](evidence/2026-12-01/conda-8da8745-default-client-native.json)
[Original Linux default-client Conda reports](evidence/2026-12-01/github-0e8f7a5-conda-modern-group-native.json)
[Local Zstandard Conda result](evidence/2026-12-01/conda-559b283-zstd-local.json)

Exact `6f81eb3` strengthened the stock client fixture to require observed
HTTP 200 responses from the native and `noarch` Zstandard indexes on both
hosted and pinned group channels. Its clean macOS ARM64 run passed 59 scoped
checks with stock micromamba 2.9.0, PostgreSQL 16.16 and 44 matched source
files; the full lint gate passed. Each bounded trace probe intentionally
requested an absent inert package, while separate successful stock commands
downloaded and installed the exact dependency graphs. Raw authenticated URLs
remain private. The first `07d6e05` local replay failed a literal URL matcher
because micromamba included user information; `6f81eb3` compares the parsed
owned path and status.
[Stock compressed-index trace result](evidence/2026-12-01/conda-6f81eb3-zstd-stock-trace-local.json)

Both original `bc22bce` Linux x64 and ARM64 Conda jobs passed the 59-check
stock micromamba 2.9.0 profile on PostgreSQL 16.16. Their structured reports
passed the committed validator and matched all 44 reported source hashes per
job to the exact pushed commit. The checks observed HTTP 200 for native and
`noarch` Zstandard indexes on hosted and pinned group channels. Original raw
job logs were not independently reviewed for this checkpoint. The same commit's
strict Go checksum workflow failed on three architectures, and aggregate CI
failed with its macOS ARM64 bounded fuzz job cancelled. Proxy members,
retained snapshots across unrelated publication, larger graphs and broad
release readiness remain open.
[Original Linux Zstandard Conda reports](evidence/2026-12-01/github-bc22bce-conda-zstandard-native.json)

Exact `db6609e` added stock micromamba `search` assertions for hosted and
authenticated pinned group channels. Its clean macOS ARM64 run passed 63
scoped checks on PostgreSQL 16.16 and matched 44 source files. Six fresh
search commands returned exact approved native and `noarch` archive digests,
selected only the current group owner, removed denied hosted builds and hid
the denied group name with its lower collision. Independent comparison of
the private client outputs matched the fixture SHA-256 values; full lint
passed. The Conda search capability and journey remain `implementing`:
proxy channels, broader authorization and lifecycle changes, alternate
clients and production workloads are still open.
[Local stock Conda search result](evidence/2026-12-01/conda-db6609e-search-local.json)

Both original `7e8c277` Linux x64 and ARM64 Conda jobs passed the 63-check
stock micromamba 2.9.0 profile with PostgreSQL 16.16. Their structured
reports passed the committed validator and matched 44 exact source files per
job. The added search checks covered approved native and portable hosted
builds, selected group ownership and current denial. Original raw job logs
were not independently reviewed. Proxy search, retained snapshots across
unrelated publication, additional clients and production workloads remain
open; broad readiness stays false.
[Original Linux Conda search reports](evidence/2026-12-01/github-7e8c277-conda-search-native.json)

`d25394c` passed the hosted CRAN, Conda and protected console integration
tests with PostgreSQL 16.16 and the four source gates. On macOS ARM64,
exact `530472a` passed ten stock R 4.6.2 checks and 19 declarative checks.
R selected the newer numeric source version and exact dependency, fetched
the same archives after restart, and used the approved earlier version
after the latest digest was denied. It refused a direct fetch of that digest.
[CRAN product PostgreSQL evidence](evidence/2026-11-19/cran-d25394c-hosted-postgres.json)
[Stock R native source evidence](evidence/2026-11-19/cran-530472a-hosted-stock-r-native.json)

Both original Linux jobs at `d36a76f` passed 29 combined checks with stock
R 4.3.3 and PostgreSQL 16.15. Each matched 21 source files.
[Original Linux stock R reports](evidence/2026-11-19/github-d36a76f-cran-hosted-stock-r-native.json)

Exact `b3a0b5c` also installed the two verified inert archives before and
after restart with the original R 4.6.2 interpreter and PostgreSQL 16.16.
It matched each installed version and original data file in a fresh private
library. A private launcher relocated the stock R subprocesses to the
owned runtime tree. The fixture contained no package hooks or code.
[Stock R inert installation evidence](evidence/2026-11-19/cran-b3a0b5c-inert-install-native.json)

Exact `588a24e` passed 36 combined checks on macOS ARM64 with R 4.6.2 and
PostgreSQL 16.16. Stock R followed the historical archive listing, refused
the older archive after its digest was denied, and retrieved the original
bytes after reapproval. Both original Linux jobs stopped at the first
inert installation with exit 1. The original logs leave the cause open.
[Historical archive replay](evidence/2026-11-19/cran-588a24e-historical-source-native.json)
[Original Linux x64 failure](evidence/2026-11-19/cran-588a24e-amd64-first-failure.json)
[Original Linux ARM64 failure](evidence/2026-11-19/cran-588a24e-arm64-first-failure.json)

Exact `3b2c2a3` passed ten PostgreSQL 16.16 regressions and the four source
gates. The ordered CRAN group guarded selected source grants and reviews,
applied explicit package ownership, and invalidated an earlier transfer
admission when a preferred source acquired the package. The tests also
covered ownership after retirement and digest-bound downloads.
[CRAN ordered group PostgreSQL evidence](evidence/2026-11-19/cran-3b2c2a3-ordered-group-postgres.json)

Exact `fc54a58` passed 45 checks on macOS ARM64 with stock R 4.6.2 and
PostgreSQL 16.16, including nine ordered-group checks. Stock R fetched the
same exact graph from two source members after restart. Denying the owning
archive left the lower collision hidden. Revoking a source grant stopped
the corresponding group reads. Both original Linux jobs passed the same
45-check scope with stock R 4.3.3, PostgreSQL 16.15 and 29 independently
matched source hashes per job. They also completed the two inert hosted
installation checks that had stopped on the preceding candidate.
[macOS stock R ordered group evidence](evidence/2026-11-19/cran-fc54a58-ordered-group-stock-r-native.json)
[Original Linux stock R reports](evidence/2026-11-19/github-fc54a58-cran-hosted-stock-r-native.json)

Exact `c4570e8` passed 57 combined checks on macOS ARM64 with stock R
4.6.2 and PostgreSQL 16.16, including 12 hosted binary checks. R used its
native platform and series URL, built two inert packages and installed
the original binaries into a fresh private library before and after
restart. Current denial removed the dependency from discovery and refused
its exact URL. Real PostgreSQL tests separately checked Windows ZIP
publication, platform isolation, byte ranges, immutability and review.
Stock Windows installation and compiled binaries still need qualification.
[CRAN binary evidence](evidence/2026-11-19/cran-c4570e8-platform-binary-native.json)

Exact `41e9110` passed 69 combined checks with stock R 4.6.2 on macOS
ARM64 and PostgreSQL 16.16, including 12 checksum-bound proxy checks. R
downloaded the exact application and dependency after restart with the
origin offline and zero new origin requests. Current review and a changed
catalog entry fenced known URLs. The PostgreSQL concurrency check confirmed
that a superseded archive download was refused and its lease recorded as
failed. Both original `8a56a19` Linux jobs passed the 57-check source
profile with R 4.3.3 and PostgreSQL 16.16. Each matched 39 source hashes.
Mirrors that supply only MD5 remain open.
[CRAN proxy evidence](evidence/2026-11-19/cran-41e9110-checksum-proxy-native.json)
[Original Linux proxy reports](evidence/2026-11-19/github-8a56a19-cran-hosted-stock-r-native.json)
[First concurrent test result](evidence/2026-11-19/cran-b355818-proxy-superseded-fixture-first-failure.json)

The original `55ccc7c` Linux x64 runtime report stopped in durable jobs at
68 checks. The original `08457df` Linux x64 runtime report passed durable
jobs and leases, then stopped in Chromium at two reported checks. The
bounded runtime summaries retain those outcomes. The exact assertions and
causes remain open.
[Original durable-jobs runtime result](evidence/2026-11-19/github-55ccc7c-main-amd64-safe-failure.json)
[Original Chromium runtime result](evidence/2026-11-19/github-08457df-main-amd64-safe-failure.json)

The same `2af9921` native source passed 12 stock Helm 4.2.2 OCI checks over
trusted HTTPS against PostgreSQL 16.16. Separate writer and reader identities
published and pulled two exact chart archives, including a build-metadata
version. Mandatory review, chart-layer denial, restart and grant revocation
were exercised. The first attempt selected the system Keychain helper. The
matching disposable fixture credential was removed and the corrected replay
used file-only logins. The hosted OCI fixture now checks that isolation.
[Native Helm OCI TLS evidence](evidence/2026-11-19/helm-oci-2af9921-tls-native.json)

Both original `ee1e955` Linux OCI jobs passed 219 checks, including five new
role-specific checks for file-only Helm logins. The unchanged verifier still
expected 214 checks and refused those reports. Its repair selects the inventory
from the candidate's OCI fixture source.
[Original OCI reports and verifier refusal](evidence/2026-11-19/github-ee1e955-helm-file-only-first-verifier.json)
[Successful local report revalidation](evidence/2026-11-19/github-ee1e955-helm-file-only-revalidated.json)

The independent `b88d397` schema 18 daemon and stock ORAS 1.3.6 passed
122 controlled upgrade checks against `910359d` on macOS ARM64 with
PostgreSQL 16.16. The replay covered retained artifact lifecycle and original
export state. Rolling upgrade and independent-host recovery remain open.
[Schema 18 to 19 lifecycle evidence](evidence/2026-11-19/schema18-to-19-910359d-native.json)
[Native Cargo search evidence](evidence/2026-11-19/cargo-35c3708-search-native.json)
[Expanded native Cargo evidence](evidence/2026-11-18/cargo-a39c952-native.json)
[Native Cargo lifecycle evidence](evidence/2026-11-18/cargo-45f2799-lifecycle-native.json)
[Original native Linux Cargo and provider results](evidence/2026-11-18/github-61b2e8a-cargo-and-provider-native.json)
[Hosted Cargo setup](docs/operator/cargo.md)

The original `12b04b6` campaign ended with 28 passes and two offline-media
readiness failures. Its original native media failures stay separate from
the later corrected profile.
[Original `12b04b6` observations](evidence/2026-11-18/github-12b04b6-original-completed.json)

The original `4821316` campaign ended with 30 passes, one Maven bootstrap
failure, and one cancelled macOS job. The original `3639a74` campaign ended
with 28 passes, one Ivy bootstrap failure, and one cancelled macOS job.
Both cancelled jobs had no assigned runner or retrievable log.
[Original `4821316` observations](evidence/2026-11-18/github-4821316-original-completed.json)
[Original `3639a74` observations](evidence/2026-11-18/github-3639a74-original-terminal-families.json)

The cold `e4adc19` recovery fixture passed 17 runtime checks and 12 backup
controls. With registry and worker stopped, stock PostgreSQL 16.15 captured
and verified a physical backup. A fresh database volume preserved the journal
head and all 57 forced-RLS tenant tables. Stock npm installed the exact
approved bytes over the original TLS trust after recovery. The fixture
detected a missing key and a changed object before startup.
[Cold recovery result](evidence/2026-11-18/cold-recovery-e4adc19-arm64.json)
The `f9c0032` pairing tool sealed and verified 1,573 files from a separate
stock PostgreSQL backup and the stopped runtime. A fresh test volume restored
directly from this sealed copy and passed the same stock-client checks.
[Sealed snapshot result](evidence/2026-11-18/cold-snapshot-f9c0032-arm64-native.json)
The pre-start check at `255326b` accepted the exact restored database and
refused a separate snapshot missing a referenced object. After a real
registry mutation advanced the journal, it refused the earlier checkpoint.
[Native restore check](evidence/2026-11-18/cold-restore-guard-255326b-arm64.json)
At `c066084`, an actual interrupted materialization left only private
provisional files. The verifier refused that partial tree. A retry to the
same destination completed and independently reverified 1,573 files.
[Cold copy interruption and retry](evidence/2026-11-18/cold-snapshot-materialize-c066084.json)

The exact `a2b2283` native replay passed 11 cold recovery checks with stock
PostgreSQL 16.16 on macOS ARM64. The sealed pair held 1,285 files. The fresh
database retained one tenant journal head, all 59 forced-RLS tenant tables,
the original Cargo owner ID and its exact approved archive. A fresh stock
Cargo consumer fetched the restored bytes with the original grant and TLS
trust. Live backups, point-in-time restore and independent hosts remain open.
[Schema 19 native cold recovery evidence](evidence/2026-11-19/cold-schema19-a2b2283-native.json)

The packaged Helm chart passed 13 deployment checks at `f245757` on an
isolated ARM64 Kubernetes 1.35 cluster. Restricted Pod Security admitted the
registry and worker, which used verified TLS to real PostgreSQL. Stock npm
published from a blank registry and installed the approved bytes after Pod
replacement. Helm uninstall retained the operator-owned claim and Secrets.
Managed storage, additional architectures, backup, upgrade and rollback
still require qualification.
[Helm deployment evidence](evidence/2026-11-18/helm-f245757-arm64-kind.json)

## Durable state and remaining scope

All18 migration definitions remain frozen. Schema18 checksum is
6c60ac3e1228e57b54cdd99397ef4bccfb91cbd942b3437e41a63441b9ad1035.
The appended schema 19 ownership step has checksum
0645615e7c59635cbfd0b9f8ffe610ad91dd4fefabf61ebc216852af64247561.
Qualified17/bb6f728 remains the native historical pin. Only the two exact frozen
schema17 exceptions exist; new22-contract source requires its own native campaign.
Primary remains stopped at11/5483878b with ten receipts and unchanged selected
binaries. New binaries stay.cache; ignored.private0700/.cache and originals remain.

Complete remaining workspace/local immutable inputs, package/platform/permission/
provenance closure, private hosted/proxy/group precedence and authority, current
scan/import/server-session/operator/console outcomes, lifecycle/physical GC,
providers/Windows writes and collection locks, production
Helm and disconnected install,
backup/HA/scale/soak and all450/41/14case/7environment/later scope. External legal,
licensed-comparator and capacity inputs block only their rows. Strict0126 and
original unresolved durable-jobs0122 remain open. No autonomous delegation.

The exact preceding status is retained in
[status history](docs/qualification/status-history-before-windows-ci.md), SHA256
2d0e3df0301c05e9e79ddc3076354f5dfb3b0a366564697f6026455bba628ed6.
