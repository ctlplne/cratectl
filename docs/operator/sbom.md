# Software bills of materials

Attach SPDX 2.x JSON, SPDX 3.0 JSON-LD or CycloneDX 1.x JSON SBOMs to stored
artifacts, or have the scan agent generate them with a pinned syft (`"generate_sboms": true`; see
[Generated SBOMs](assessment.md#generated-sboms)). To attach your own,
generate it with your usual tool, for example syft:

```sh
syft scan dir:. -o spdx-json=sbom.spdx.json -o cyclonedx-json=sbom.cdx.json
curl --header @/private/writer.header --request PUT --data-binary @sbom.cdx.json \
  "https://cratectl.example.test/api/v1/repositories/apps/sbom?path=acme-app/1.0.0/acme-app.tgz"
```

Each SBOM is bound to the artifact's digest at the time it is attached; if
those bytes are replaced the SBOM is no longer returned. Read the normalized
components (name, version, package URL and licenses) with
`GET .../sbom?path=...&format=cyclonedx`, or the original document with
`&document=1`. Scanning and license policy evaluate these components.

SPDX 2.x and SPDX 3.0 documents are both the `spdx` format; `spec_version`
says which, and attaching one replaces the other. syft writes SPDX 3.0 with
`-o spdx-json@3.0=sbom.spdx3.json`. From an SPDX 3.0 graph, each
`software_Package` is a component with its `software_packageVersion`, its
package URL (`software_packageUrl`, or a `packageUrl` external identifier)
and its concluded, else declared, license through its license
relationships. A root element of the SBOM without a package URL is the
scanned source and is not a component.
