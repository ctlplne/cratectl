# Vulnerability, license and intake assessment

cratectl assesses stored artifacts against vulnerability intelligence you
import, with a maintained scanner that runs outside the registry process.

## Intelligence feeds

1. Publish OSV database archives (one `all.zip` per ecosystem) to a hosted
   generic repository, for example `intel/osv/2026-12-16/npm/all.zip`.
2. Configure the feed once with the public keys that sign its manifests:
   `PUT /api/v1/intelligence/feeds/osv {"public_keys": [PEM], "repository": "intel", "max_age_seconds": 86400}`.
3. Sign a manifest outside cratectl as a DSSE envelope with payload type
   `application/vnd.cratectl.intelligence.manifest.v1+json`:
   `{"feed": "osv", "version": 7, "published_at": "...", "archives": {"npm": {"path": "...", "sha256": "..."}}}`
   and import it with `POST /api/v1/intelligence/feeds/osv/snapshots`.

A snapshot must be newer than the current one in both version and
publication time; replays are refused with `intelligence_rollback`. Every
archive must already be stored with the manifest digest.
`GET /api/v1/intelligence/feeds/osv` reports the current version, age and
whether it is stale.

The console's **Intelligence** page lists, for administrators, the feeds the
vulnerability policies on a page of repositories name, and shows a feed's
current snapshot: its version, publication time and age, its archives and
their digests, and whether it is stale. Anyone can look a feed up by name. A
stale snapshot, or none, is marked, since content it would assess stays
unassessed.

## Policy and scans

Set a repository policy:
`PUT /api/v1/repositories/apps/vulnerability-policy {"policy": {"feed": "osv", "max_cvss": 7.0, "deny_unscored": false, "denied_licenses": ["GPL-3.0-only"]}}`.
Combine it with `require_review` so that unassessed content is not served.

Name the scanner credentials in the policy with `"scanner_actors": ["scan-bot"]`;
only they may report results, so publishers cannot assess their own content.

Attach an SBOM (see `sbom.md`), or let the scan agent generate one (see
[Generated SBOMs](#generated-sboms)), then request a scan:
`POST /api/v1/repositories/apps/scans {"path": ...}`. The content is
unassessed until a scanner reports. Run the scan agent, on any host, with a
scanner credential:

```sh
cratectl scan-agent --config scan-bot.json --repository apps \
  --osv-scanner /opt/osv-scanner/osv-scanner --osv-scanner-sha256 <sha256>
```

The agent takes the pending scans, downloads only the SBOMs and the current
snapshot's archives (verifying their digests) and runs the pinned scanner in
a separate process with an empty environment, a private temporary directory,
offline flags and time and output limits. It fetches package bytes only when
the policy asks for SBOM generation, secret scanning, reachability or code
analysis, and only as a scanner actor. The server accepts a result only from
a scanner actor, for the artifact's current bytes and the feed's current
snapshot.

On Linux the agent also confines every analyzer with Landlock (ADR 0181).
It re-executes itself as a launcher that restricts itself and then runs the
analyzer. The analyzer may read system directories, its own installation
and the staged inputs. It may write only its private directory, and cannot
make TCP connections. The agent's home and credential files are out of
reach. osv-scanner may also list directory names, but not read their
files. `--sandbox auto` (the default) confines analyzers where the kernel
offers Landlock, `required` refuses to run without it, and `off` disables
it. Each result's `isolation` names the Landlock ABI and what it restricted.

The decision is bound to the artifact digest, the policy digest and the
snapshot version:

- `denied` when an unsuppressed finding scores at or above `max_cvss`, when
  `deny_unscored` is set and a finding has no score, or when a component's
  license is denied. A license matches as the SBOM records it, which is how
  the package declares it: an SPDX ID such as `GPL-2.0-or-later` where its
  metadata gives one, or a bare name such as `LGPL` (chardet's wheel
  metadata) where it does not. So list each spelling the policy means;
- `unassessed` when the bytes were stored more recently than the policy's
  `min_age_seconds` maturity period, even if the scan is clean. With
  `"maturity_clock": "published"` the period runs from the upstream's
  publication time instead; see
  [Maturity from upstream publication](#maturity-from-upstream-publication);
- `allowed` otherwise;
- `unassessed` when there is no SBOM, the scan failed, no snapshot exists,
  the snapshot is stale or newer than the scan, or the bytes changed. A
  missing result is never treated as clean.

Manual decisions by administrators are never replaced by scans.

When an evaluation newly denies content under the repository's policy, it
journals `artifact.quarantined`. This covers a scan report and a
re-evaluation after a policy or intelligence change. The event names the
repository, path, digest, reasons (at most 16), finding kinds (`secret`,
`vulnerability`, `code`) and the repository's owners and owner teams, so
the receiver can route it to them. It never includes a secret's value,
because the scan agent redacts findings before reporting. A tenant's
notification endpoints can receive the event, as they receive emergency
grants (see [emergency access](emergency-access.md)):

```json
{"upstream": {"url": "https://hooks.example.com/cratectl", "networks": ["0.0.0.0/0", "::/0"]},
 "events": ["artifact.quarantined"]}
```

The delivery is recorded in the same transaction as the denial, and a
worker run with `--notifications` posts it.
`GET .../scans?path=` returns findings, reasons and the isolation used.

In the console, **Inspect** on a package in **Packages** shows its security
evidence: the decision, the scan's status, snapshot and scanner, the
policy's reasons, and each finding (a vulnerability with its aliases, score
and reachability trace, a secret's location, or a code-analysis rule with
its file, line and ratings). A scan of other bytes than the path now holds,
or one that failed, is marked so, never shown as clean. Writers and
administrators request a new scan there.

Administrators set, review and remove a hosted repository's vulnerability
policy in the console, under **Settings** on the repository: the feed and
threshold, scanner actors, denied licenses, maturity, secret and
malicious-package denial, reachability, code-analysis languages and
threshold, and SBOM generation. Saving replaces the whole policy, which the
server validates as it does through the API.

The worker (`cratectld worker`) evaluates scans again when time alone
changes what the policy decides (ADR 0164):

- Held content is released once its bytes have been stored, or published
  upstream, for `min_age_seconds`. Clean content is then served without a
  policy change (`artifact.scan.matured`).
- When a waiver expires, the findings it suppressed count again
  (`vulnerability.waiver.expired`).
- When a feed's current snapshot is older than the feed's
  `max_age_seconds`, content it allowed becomes unassessed until a newer
  snapshot is imported and the content rescanned
  (`intelligence.snapshot.stale`).

Run the worker with a worker credential for the tenant, as for its other
duties. Without one, these changes take effect only at the next scan or
policy change.

## Waivers, VEX and rescans

- `PUT .../waivers/{id} {"vulnerability": "CVE-...", "purl_prefix": "pkg:npm/lodash@", "reason": "...", "expires_at": "..."}`
  waives one vulnerability for matching packages for at most a year;
  `DELETE` removes it. The worker applies its expiry when it passes. An ID is
  unique in the tenant, and a repository can have 1,000 waivers that have not
  expired.
- `PUT .../vex?path=` attaches an OpenVEX document; `not_affected` and
  `fixed` statements suppress matching findings for those bytes.
- `POST .../scans/evaluate` re-applies policy, waivers, VEX and intelligence
  age; `POST .../scans/rescan` queues every artifact with an SBOM for the scan
  agent, holding each until its new result.
- After a new snapshot is imported, the agent's queue also offers every
  completed scan made against an older snapshot, after the requested ones.
  Run the agent and it applies the new intelligence. Each such scan keeps
  its decision until its new result arrives.

## Reverse impact

`GET /api/v1/impact?vulnerability=CVE-2099-0003&depth=4` lists the artifacts
you can read whose latest complete scan reports that vulnerability (by ID or
alias), with their decisions, and the builds that consumed those bytes,
directly or through other builds' outputs.

Each artifact also carries its exploitability evidence (ADR 0192): the scan's
`reachability` (`called`, `imported` or `required`) and its trace, the
covering VEX statement's `status` and `justification`, and an active
`waiver`. `exploitability` names the most authoritative of these: the VEX
status, then `waived`, then the reachability, else `unanalyzed`.

It also lists the releases whose manifests carry impacted bytes, either an
impacted artifact or the output of an impacted build, with the stages where
each release is current. Promotions record deployments, so the stages say
where the vulnerable code runs. A release is listed only when you can read
every repository its manifest names. Depth bounds the builds followed, and so
the releases reached through their outputs.

The console's **Impact** page asks the same question for any credential. It
counts the impacted artifacts as exploitable (a VEX `affected` status or
called vulnerable code), unresolved (no decision yet) or resolved (waived,
or a VEX `fixed` or `not_affected` status), lists them with the most
concerning first, each with its evidence and decision, and then the impacted
builds and releases with where each release is deployed. **Refresh impact**
reads the current answer after a VEX statement or waiver changes it.

## Secrets and malicious packages

- `"deny_secrets": true` makes the scan agent also scan each package's bytes
  with a pinned gitleaks (`--gitleaks` and `--gitleaks-sha256`), traversing
  nested archives with redaction. Findings name the rule, the file inside the
  package and the line, never the secret. Only scanner actors can read
  package bytes through `GET .../scans/content`, and only when the policy
  denies secrets or analyzes reachability or code.
- `"deny_malicious": true` denies any package named by a malicious-package
  advisory (an ID or alias starting with `MAL-`, as in the OpenSSF
  malicious-packages feed published through OSV) whatever its score.
  Detection depends on the advisories in your imported intelligence.

## Reachability

`"analyze_reachability": true` makes the scan agent analyze each Go
executable with a pinned govulncheck (`--govulncheck` and
`--govulncheck-sha256`) in binary mode, against the Go advisories in the
current intelligence snapshot. The agent reads the executable's symbols and
build information; it never runs it. Each matching finding records
`reachability`:

- `called`: a vulnerable function is linked and reachable;
- `imported`: only the vulnerable package is linked;
- `required`: only its module is.

`reachability_trace` names the evidence, such as
`govulncheck: golang.org/x/text/language.ParseAcceptLanguage`. Advisories
that govulncheck finds but the SBOM scan missed are added as findings.

`"deny_reachable_only": true` (which requires `analyze_reachability`) stops
threshold and unscored denials for findings proven `imported` or `required`.
The reasons say so. A finding without analysis, such as one in a
non-Go artifact, still counts. Secrets and malicious-package denials are
unaffected. Reachability describes this executable only: a library package
has no single call graph, so its findings stay package-level.

The full Go vulnerability database (OSV's `Go/all.zip`) carries no CVSS
scores, so with it set `"deny_unscored": true` and let reachability release
what is not called. The agent scans a Go executable's standard library at
the version its purl states: syft records `go1.27.5`, which no advisory range
can be compared with, and that once matched every standard-library advisory
(ADR 0140).

## Code analysis

`"analyze_code": true` makes the scan agent statically analyze Python
packages (sdists, wheels, zips and lone `.py` files) with a pinned Bandit
(`--bandit` and `--bandit-sha256`, the launcher's SHA-256). The agent
extracts only the `.py` files, refusing links and paths that escape, within
size and count limits. Bandit parses each file's syntax tree; nothing is
imported or run. `# nosec` markers in the package are ignored.

Findings have `"kind": "code"`, an ID such as `CODE:bandit-B602`, the CWE as
an alias, the file and line, and `severity` and `confidence`.
`"deny_code_severity": "high"` (or `medium` or `low`) denies content with a
finding of at least that severity and at least medium confidence. Others are
recorded in the reasons. A file Bandit cannot parse fails the scan, because
an unanalyzed file is not a clean result. Waivers apply to code findings by
ID.

`"code_languages": ["python", "javascript"]` also analyzes JavaScript with
ESLint and eslint-plugin-security (ADR 0188); the default is `["python"]`.
Install the analyzer the agent pins, then pass it with `--eslint`, and pass
Node.js with `--node` and `--node-sha256`:

```sh
cratectl eslint-manifest --output /opt/cratectl-eslint
(cd /opt/cratectl-eslint && npm ci --ignore-scripts)
```

The agent extracts `.js`, `.cjs`, `.mjs` and `package.json` files and writes
its own ESLint configuration, so nothing in a package configures the
analysis. `.js` files parse as their nearest `package.json` `type` says, and
`eslint-disable` comments are ignored. Findings have IDs such as
`CODE:eslint-detect-child-process`, one per file and rule with a count; ADR
0188 lists each rule's severity, confidence and CWE.

`"jvm"` in `code_languages` analyzes the bytecode of jars and wars with
SpotBugs 4.10.5 and the find-sec-bugs 1.14.0 plugin (ADR 0194). Pass a Java
runtime with `--java` and `--java-sha256`, the unpacked SpotBugs release
with `--spotbugs`, and the plugin jar with `--findsecbugs`; the agent
accepts only the release and plugin whose digests it carries. SpotBugs
reads class files without loading or running them. The agent analyzes a
copy holding only the package's class files and the archives it bundles
one level deep, such as a war's `WEB-INF/lib` jars, in which annotations
that would suppress SpotBugs warnings, such as `@SuppressFBWarnings`, are
renamed so they do not. Findings have IDs such as
`CODE:spotbugs-COMMAND_INJECTION`, with the source file and line the class
records. A class file SpotBugs cannot read, or deeper nesting, fails the
scan.

`"go"` in `code_languages` analyzes Go module archives (`MODULE/@v/VERSION.zip`)
with gosec 2.30.0 (ADR 0195). Pass it with `--gosec` and `--gosec-sha256`,
and the go command it loads packages with as `--go` and `--go-sha256`. The
agent extracts the module without its `vendor` directories and runs gosec
offline, without the module's dependencies, as the module builds for Linux,
macOS and Windows; `#nosec` and `gosec:disable` annotations are ignored.
gosec's syntax rules analyze every package. Its SSA and taint rules, such as
G702 (a command built from a request), analyze only packages whose imports
the standard library resolves, since dependencies are not fetched. Findings
have IDs such as `CODE:gosec-G702`; ADR 0195 lists each rule's severity. Any
Go error other than an unresolved import, such as a syntax error or a
`go.mod` that needs a newer Go than the agent's, fails the scan. Code in a
language the policy does not list is not analyzed.

## Generated SBOMs

`"generate_sboms": true` makes the scan agent generate an SBOM for content
that has none, with a pinned syft (`--syft` and `--syft-sha256`). The agent
reads the package's bytes and checks their digest. It unpacks gzip tars,
plain tars (such as gems) and zips (such as wheels and NuGet packages),
keeping only regular files with clean relative names, within count and size
limits. Java archives stay whole, because syft reads them directly. Nothing
in the package runs.

syft catalogs the files with its directory and installed-package
catalogers, so a package's own identity is found, for example
`pkg:npm/NAME@VERSION` from an npm tarball's `package.json` or
`pkg:pypi/NAME@VERSION` from a wheel's metadata. It runs as the scanner does:
a separate process with an empty environment and a private temporary
directory, offline, with time and output limits. The agent attaches the
CycloneDX and SPDX SBOMs to the artifact as the scanner actor, then scans the
CycloneDX one. A
package in which syft finds no package fails its scan, so missing evidence
never reads as clean.

## Maturity from upstream publication

A proxy first stores a long-published version when someone first asks for
it. Measured from that moment, a maturity period would hold every version
as new, old or not. With `"maturity_clock": "published"` in the
vulnerability policy, the period runs from the upstream's publication
time, where the upstream's catalog states one and it is earlier than the
time cratectl stored the bytes:

```json
{"policy": {"feed": "osv", "max_cvss": 7.0, "scanner_actors": ["scan-bot"],
  "min_age_seconds": 604800, "maturity_clock": "published"}}
```

A version published in 2020 is then allowed as soon as its scan is clean,
while one published an hour ago waits out the week. The reason names the
clock: `published upstream N seconds ago, within the ...` or
`stored N seconds ago, within the ...`.

npm proxies record each version's time from the registry's `time` map.
PyPI proxies record each file's `upload-time` from a JSON simple index
(PEP 700); an HTML index carries none. Cargo proxies record each sparse
index entry's `pubtime`, as crates.io publishes it. RubyGems proxies read
each gem's `created_at` from the upstream's versions API
(`api/v1/versions/NAME.json`, which rubygems.org serves). An upstream
without it states no time. NuGet proxies read each version's `published`
from the registration resource named by `settings.nuget_registration` (the
upstream's `RegistrationsBaseUrl`; for nuget.org,
`https://api.nuget.org/v3/registration5-gz-semver2/`). Other formats use the stored time until they
record one. Opting in trusts
the upstream's clock: an upstream that backdates a version shortens its
hold. Keep the default (`"stored"`) for an upstream you do not trust for
this.

With `require_review`, an npm, PyPI, Cargo, RubyGems or NuGet proxy quarantines on first request,
as a repository firewall does:

- A version never fetched is listed, so a client's first request stores
  its bytes for assessment. That request is refused.
- A version whose bytes are held and not yet allowed (including one held
  for maturity) is left out of package metadata, so clients resolve an
  allowed version instead.
- Once the version is allowed, it is listed and served.
