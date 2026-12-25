# 0261. One answer of a source for many requests

Status: accepted. Extends ADR 0081.

## Problem

Clients download the packages of a project side by side. A proxy binds such a
download to what the source's index said, so that a replaced index never changes
the bytes behind an address. Many sources forbid resting on an earlier index, as
Artifactory, Nexus and cratectl itself do for private repositories. The proxy then
asked the source again for every request, and each answer voided what the other
requests had just been told. Conda's eight parallel downloads from a cold proxy
all failed. A second fault hid behind this one: some indexes and stored catalogs
were written with their entries in random order, so an unchanged source seemed to
have changed at every look, and with it the addresses that contain a digest.

## Decision

1. A request may rest on an answer that the source gave to another request after
   this one arrived. HTTP allows a cache to combine such requests (RFC 9111,
   section 4). A burst asks the source once.
2. A request that saw the source confirm an index is served from it, even if
   somebody asks the source again before the request is done. The digest decides: if
   the newer answer differs, the request is refused as before.
3. All JSON is written with its keys in order. `make lint` checks this for the
   library that does not do so by itself.
4. The indexes of hosted CRAN and Composer repositories state the SHA-256 of each
   file. Proxies need it, so one cratectl can now be the source of another in these
   formats too.

## Consequences

- Sources that forbid caching get fewer questions, and clients shorter waits.
- An index that changes while a client downloads still ends that client's older
  downloads with an error that says so. The client reads the index again.
