# 0129: Vagrant box repositories

Status: accepted. Local macOS ARM64 evidence with stock Vagrant 2.4.9
(amd64, emulated) in a Debian 13 container; no Linux replay yet.

## Problem

GOAL section 5 requires Vagrant box repositories (FMT.VAGRANT.*): catalogs
that `vagrant box add` resolves to versioned, checksummed box files.

## Decision

1. **Boxes.** A writer publishes a box file at
   `ORG/BOX/VERSION/PROVIDER.box`. The box must be a tar (optionally gzip) or
   zip archive whose top-level `metadata.json` names that provider. Disk
   images are never unpacked.
2. **Catalogs.** `ORG/BOX` serves Vagrant's catalog JSON, built from current
   references in numeric version order. Each provider entry carries the
   box's SHA-256, which Vagrant verifies. Denied, unreviewed and retired
   boxes are absent, so Vagrant takes the newest remaining version and
   cannot pin a removed one.
3. **Authentication.** Vagrant sends `VAGRANT_CLOUD_TOKEN` to the host named
   by `VAGRANT_SERVER_URL` for both catalog and box requests, so readers use
   that setting. Credentials in the catalog URL are not forwarded to box
   downloads.
4. **Groups and replicas.** A group serves each version and provider from
   the first member that holds it. Replicas re-check every box.
5. **Proxies.** A proxy caches the upstream catalog under its cache policy.
   It offers only providers with a SHA-256 checksum, each pointing at the
   proxy, and admits a box only when its bytes match that SHA-256. Box URLs
   on other hosts require a configured download source. Denials and review
   apply at download.

## Consequences

Stock Vagrant adds governed boxes from hosted, group, replica and proxy
repositories. Upstream providers that offer only SHA-1 or no checksum are
not proxied.
