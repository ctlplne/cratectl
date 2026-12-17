# 0117: Proxy Puppet Forges by pinned digest

Status: accepted. Local macOS ARM64 evidence with stock OpenVox 9.5.0 against
a cratectl hosted Puppet repository upstream and the public Forge
(`https://forgeapi.puppet.com`); no Linux replay yet.

## Decision

1. **Admitted catalog.** A `puppet` proxy fills `v3/releases?module=OWNER-NAME`
   from its upstream in at most 50 pages. The proxy sets each page's `limit`
   (100, the public Forge's most) and `offset` itself and never follows the
   source's `pagination.next` links; it stops when the source gives no next
   page or an empty one. It asks the source to leave out the release
   documents it does not keep (`exclude_fields=readme changelog license
   reference`), which are most of each public Forge page. A release is kept
   only when its `metadata` names the
   module and a strict SemVer version once, its `file_sha256` is SHA-256
   hexadecimal and its `file_uri` resolves inside the upstream or a
   configured download source. The catalog is cached under the shared
   retrieval lease and cache windows.
2. **Pinned locators.** The served listing names
   `v3/files/sha256/DIGEST/OWNER-NAME-VERSION.tar.gz` in the proxy. A download
   is admitted only when the current catalog names that version and digest.
   The fill streams the archive under that digest and re-inspects its
   `metadata.json`: its module, version and dependencies must equal the
   admitted release's, or the fill fails and nothing is cached.
3. **Policy.** Current decisions, review and lifecycle apply to archives; the
   proxy is read-only. A source that sends `no-store` needs `allow_no_store`.

## Consequences

- Stock puppet installs a public module and its dependency from the public
  Forge through the proxy, with listings spanning several pages.
- A source that ignores `offset` but keeps announcing a next page fails the
  fill once the 50-page budget is spent, rather than looping.
