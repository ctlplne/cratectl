# 0120: Serve CocoaPods repositories as CDN sources

Status: accepted. Local macOS ARM64 evidence with stock CocoaPods 1.17.0;
no Linux replay yet.

## Problem

GOAL requires CocoaPods repositories (FMT.COCOAPODS). CocoaPods resolves a
CDN source by reading `CocoaPods-version.yml`, then, per pod, the shard file
`all_pods_versions_A_B_C.txt` (A, B and C are the first hex digits of the
MD5 of the pod name) and the JSON podspec under
`Specs/A/B/C/NAME/VERSION/NAME.podspec.json`. It downloads each pod from the
podspec's `source`, reading credentials from `~/.netrc` for both.

## Decision

1. **Repository.** A hosted repository with `format: cocoapods` serves a CDN
   source at `/cocoapods/REPOSITORY/`. A Podfile names it with `source`.
2. **Publication.** A writer uploads, for each version, the source archive
   `pods/NAME/VERSION/NAME-VERSION.tar.gz` (a gzip tar of safe relative
   regular files and directories, checked without extraction) and then the
   JSON podspec `pods/NAME/VERSION/NAME.podspec.json`, which must name the
   path's pod and version. Both are immutable. Ruby podspecs are refused;
   cratectl never evaluates podspec code.
3. **Serving.** Indexes list only versions whose podspecs pass current
   decisions, review and lifecycle. A served podspec's `source` is replaced
   by the stored archive's URL and SHA-256, so CocoaPods downloads from and
   verifies against cratectl whatever source the publisher declared.
4. **Groups.** A group serves each pod from its owner: the member named by
   namespace ownership, or else the first hosted member holding any version
   of it. Other members' versions of that pod stay hidden. Proxy members
   (ADR 0121) answer only for pods no hosted member owns: the first, in
   member order, whose versions shard lists the pod. The group's index
   files merge their lines for those pods, podspecs name the group's
   archive URLs, and the group's review applies.
5. **Replication.** Replicas re-check every archive and podspec as a hosted
   upload would.

## Consequences

Publishers upload with curl; CocoaPods trunk and `pod repo push` are not
emulated. `prepare_command` and other client-side hooks in podspecs still run
on consumer machines, as with any CocoaPods source.
