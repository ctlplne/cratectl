# 0207: CocoaPods trunk push

Status: accepted. Local macOS ARM64 evidence with stock CocoaPods 1.17.0,
linting without compilation; Linux and macOS replay pending.

## Problem

ADR 0120 publishes a pod version with two curl uploads, its archive and
then its JSON podspec. CocoaPods authors publish with `pod trunk push`, and
the hosted CocoaPods rows name trunk-style publication as remaining.

## Decision

1. **Endpoint.** Each hosted repository answers stock `pod trunk push` at
   `https://REGISTRY/cocoapods/REPOSITORY/trunk/api/v1/pods`. Setting
   `TRUNK_SCHEME_AND_HOST` to `https://REGISTRY/cocoapods/REPOSITORY/trunk`
   points the client there, and `COCOAPODS_TRUNK_TOKEN` carries a cratectl
   token, which the client sends as `Authorization: Token`.
2. **Same publication.** The posted JSON podspec is published exactly as a
   PUT of the version's podspec is: its archive must already be published,
   the podspec must name that pod and version, and a published version is
   not replaced. Groups and proxies refuse pushes. A reader is refused by
   the same writer check as any other publication.
3. **Lint.** `pod trunk push` lints the podspec before it posts it,
   downloading the version's source. So a writer may read back an archive
   whose podspec is not yet published; readers still see a version only
   once its podspec is. The lint builds the pod with Xcode where Xcode can
   build, and only warns where it cannot, as on Linux.
4. **Receipt.** The client reads the push's status from the response's
   `Location` without credentials. The location is a sealed grant, valid
   for an hour, naming the pusher's identity and the version. Reading it
   checks that identity again and reads the published podspec, so
   revocation, grants and policy apply. A tampered grant is not found.
5. **Not emulated.** `pod trunk register`, sessions, owners and the
   public trunk's deprecation and deletion. cratectl's own grants decide
   who may push.

## Consequences

- The lint resolves dependencies from the public CocoaPods trunk only, so
  a pod that depends on another private pod is still published with curl.
  The client also refreshes its trunk CDN source before and after a push.
- Evidence: `TestCocoaPodsTrunkPushWithStockPod`. The local workstation's
  Xcode lacks its first-launch components, and installing them accepts
  Xcode's licence, so its lint ran without xcodebuild and skipped
  compilation. The macOS workflow lints with Xcode.
