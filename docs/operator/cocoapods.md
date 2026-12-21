# CocoaPods repositories

A hosted `cocoapods` repository serves a CocoaPods CDN source (ADR 0120):

```json
{"name": "pods", "format": "cocoapods", "mode": "hosted", "access": "tenant"}
```

Publish each version with a writer token: first its source archive (a gzip
tar of relative regular files and directories), then its JSON podspec, which
must name the same pod and version. Ruby podspecs are refused; cratectl never
evaluates podspec code.

```sh
curl --fail --header @/private/writer.header --upload-file AcmeKit-1.0.0.tar.gz \
  https://cratectl.example.test/cocoapods/pods/pods/AcmeKit/1.0.0/AcmeKit-1.0.0.tar.gz
curl --fail --header @/private/writer.header --upload-file AcmeKit.podspec.json \
  https://cratectl.example.test/cocoapods/pods/pods/AcmeKit/1.0.0/AcmeKit.podspec.json
```

Stock `pod trunk push` publishes the podspec instead (ADR 0207). Upload the
archive with curl as above, point the podspec's source at it, and name the
repository's trunk endpoint and a writer token:

```sh
TRUNK_SCHEME_AND_HOST=https://cratectl.example.test/cocoapods/pods/trunk \
COCOAPODS_TRUNK_TOKEN="$WRITER_TOKEN" pod trunk push AcmeKit.podspec.json
```

`pod trunk push` lints the podspec first, downloading the archive with the
writer's `~/.netrc` entry: a writer reads back an archive whose podspec is
not yet published, while readers see the version only once it is. The lint
builds the pod where Xcode can, and resolves dependencies from the public
CocoaPods trunk only, so a pod that depends on another private pod is
published with curl. `pod trunk register`, sessions and owners are not
emulated; cratectl's own grants decide who may push. The push prints a
receipt from a location that reads without credentials for an hour; the
pusher's identity is checked again when it is read.

Name the repository as a Podfile source. CocoaPods reads credentials for both
the CDN files and the archives from `~/.netrc`:

```ruby
source 'https://cratectl.example.test/cocoapods/pods/'
```

```text
machine cratectl.example.test login token password READER_TOKEN
```

Served podspecs name cratectl's own archive URL and its SHA-256 in place of
the publisher's source. Denied, unreviewed or deleted versions are not
listed. `prepare_command` and other podspec hooks still run on consumer
machines.

## Find and retain published versions

Find an exact pod version in readable hosted repositories and cached
proxy podspecs. This search uses the stored pod name and version, including
case. It makes no requests to an upstream CDN.

```sh
curl --fail --header @/private/reader.header \
  'https://cratectl.example.test/api/v1/search?package=AcmeKit&version=1.0.0&format=cocoapods'
```

In **Storage → Retention**, enter the hosted repository name. Preview a
policy with `keep_last` set to 1 to protect the most recently published
version of each pod. Publication order follows the podspec upload time,
even if an older version number was uploaded last. An archive awaiting its
podspec has no effect on ranking. Check the preview for versions still
pinned in consumer lockfiles before approving retirement.

Retiring the podspec removes the version from the CDN index and package
search. Direct archive reads also stop. The archive stays in storage.
Restore the podspec through the lifecycle action to make the same bytes
installable again, subject to current access and policy checks.

## Groups and replicas

A `group` repository serves each pod from its owner: the member named in
`namespace_owners` (a `pods/NAME/` key), or else the first hosted member
holding any version of it (ADR 0120). Replicas re-check every archive and
podspec as a hosted upload would.

Proxy members answer only for pods no hosted member owns:

- the first proxy member, in order, whose versions shard lists the pod
  serves it, unless the pod's namespace owner names another member;
- the group's shard files and `all_pods.txt` add those pods' lines from the
  proxy's copies;
- podspecs name the group's archive URLs, and the group's review applies to
  the podspecs and archives a proxy member serves.

A pod a hosted member holds, even one with no consumable version, is never
taken from a proxy.

## Proxies

A `proxy` repository serves another CDN source read-only (ADR 0121). It
caches the shard indexes and podspecs, and the source archive of each version
that is downloaded:

- An HTTP archive source must lie inside the upstream or a download source.
  The served podspec names the proxy's archive URL, keeping a declared
  SHA-256; the archive is fetched on its first download and checked against
  that digest without being extracted. Archives containing links are refused.
- A git source under one of `pod_git_archives` is cached through that host's
  archive of the tag or full commit, using GitHub's layout
  (`https://HOST/OWNER/REPO/archive/refs/tags/TAG.tar.gz`). Archives are
  cached under the cache policy: a tag that moves, or an archive the host
  regenerates, replaces the cached archive at its next fetch, as a new digest
  with its own decisions. Git sources with submodules or only a branch, ssh and
  other git URLs, and other schemes are served unchanged: CocoaPods fetches
  those itself, and cratectl neither caches nor governs their bytes.
- Redirects are followed only to the upstream and download sources.

The public CDN redirects podspecs to jsDelivr. From some networks, jsDelivr
redirects them on to the CocoaPods/Specs repository on
raw.githubusercontent.com, so name that repository too. Nearly every public
pod is a git tag on GitHub, which redirects archives to codeload:

```json
{"name": "trunk", "format": "cocoapods", "mode": "proxy", "access": "tenant",
 "settings": {"upstream": {"url": "https://cdn.cocoapods.org/", "networks": ["0.0.0.0/0", "::/0"]},
              "download_sources": [
                {"url": "https://cdn.jsdelivr.net/cocoa/", "networks": ["0.0.0.0/0", "::/0"]},
                {"url": "https://raw.githubusercontent.com/CocoaPods/Specs/", "networks": ["0.0.0.0/0", "::/0"]},
                {"url": "https://github.com/", "networks": ["0.0.0.0/0", "::/0"]},
                {"url": "https://codeload.github.com/", "networks": ["0.0.0.0/0", "::/0"]}],
              "pod_git_archives": ["https://github.com/"],
              "cache": {"fresh_seconds": 3600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

Each `pod_git_archives` entry is a lowercase https URL prefix ending in `/`
that must lie inside the upstream or a download source; a narrower prefix
such as `https://github.com/Alamofire/` limits archiving to one owner.

### Concurrency

CocoaPods reads the podspec of every version of each pod it resolves, up to
200 requests at once (`COCOAPODS_CDN_MAX_CONCURRENCY`), and retries a 503 only
five times. A proxy of the public CDN, where popular pods have about a
hundred versions, needs the server sized for that burst, for example
`--transfer-concurrency 256 --proxy-concurrency 16
--tenant-proxy-concurrency 64`; the default of 16 admitted requests refuses
most of it. Alternatively, clients can lower
`COCOAPODS_CDN_MAX_CONCURRENCY` to fit the server.
