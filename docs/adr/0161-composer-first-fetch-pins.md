# 0161: Composer first-fetch pins

Status: accepted. Local macOS ARM64 evidence with stock Composer and real
PostgreSQL, including the public packagist.org; no Linux replay yet. No
schema change: the pin is the cache path and the archive's metadata.

## Problem

A Composer proxy offered only distributions whose upstream metadata pins the
archive's SHA-256 in the `dist.sha256` extension, so every download URL could
name exact bytes. packagist.org, the default Composer registry, carries no
such digest: its GitHub archives have an empty `shasum` and name only the
commit (`dist.reference`), at `api.github.com` URLs that redirect to
`codeload.github.com`. A proxy of packagist.org therefore offered nothing.
Composer itself trusts those archives on transport security alone.

## Decision

1. **Opt-in.** `settings.composer_first_fetch_pins` (Composer proxies only)
   lets a proxy offer distributions without an upstream SHA-256. Without it,
   such versions are skipped as before, so no existing proxy weakens.
2. **Locator.** Such a distribution's URL carries `?pin=KEY`, where KEY is the
   SHA-256 of its source URL; content-pinned ones keep `?sha256=DIGEST`. Its
   archive is cached at `composer-pin/KEY/dist/VENDOR/PACKAGE/VERSION.zip`,
   and the archive's metadata records the source URL, whose key must match
   the path. The metadata's `dist.reference` is the upstream commit when it
   is a plain identifier (`[A-Za-z0-9._-]{1,128}`); a version whose reference
   is anything else is skipped.
3. **The pin.** The first fill fixes the bytes. Every later fill of that path
   must produce the same digest: different bytes fail the fill with
   `upstream_integrity_failure`, and the cached archive is retained, as a
   content-pinned archive's failed refill is. A changed source URL is a new
   key and a new path, so a lock naming the old URL never silently receives
   other bytes.
4. **Policy.** Decisions apply to the pinned bytes once the first fetch has
   cached them; before that a version has none, so under required review it
   is not listed until its archive is fetched and allowed. Lifecycle, groups
   (whose URLs carry the same `pin=` key through the group) and the binding
   to the admitted catalog apply as to content-pinned archives.
5. **Redirects.** Archives are read through the shared delivery path: from
   the configured source admitting the URL, with that source's credential,
   following a redirect only into the configured sources. packagist.org
   needs `https://api.github.com/` and `https://codeload.github.com/` as
   download sources.

## Consequences

- A first-fetch pin trusts the source and its transport for the first fetch
  only. Afterwards cratectl serves exactly those bytes, which is stronger
  than Composer's own behavior against packagist.org but weaker than an
  upstream SHA-256; operators choose it per proxy.
- If the source regenerates an archive with other bytes, that version stops
  refilling until the source serves the pinned bytes again or an operator
  deletes the cached archive; the failure names the integrity check.
- Composer receives no `shasum` for such a version, as from packagist.org.
