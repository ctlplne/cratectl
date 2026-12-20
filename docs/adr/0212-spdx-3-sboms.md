# 0212: Accept SPDX 3.0 SBOMs

Status: accepted. Local macOS ARM64 evidence with stock syft 1.57.2; Linux
replay pending.

## Problem

SBOMs attach to an artifact's exact bytes as SPDX 2.x or CycloneDX 1.x
JSON. Each is kept as sent, with a normalized component list that
scanning and license policy evaluate. SPDX 3.0 replaces SPDX 2's document
of packages with a JSON-LD graph:
- elements typed `software_Package`, `Relationship`, license elements and
  `CreationInfo`;
- a package's license reached through `hasConcludedLicense` and
  `hasDeclaredLicense` relationships.

Stock syft writes it with `-o spdx-json@3.0`. cratectl refused it as an
unsupported SBOM.

## Decision

1. **Detection.** A JSON document whose `@context` names
   `https://spdx.org/rdf/3.0.N/spdx-context.jsonld`, as a string or in a
   list, without `spdxVersion` or `bomFormat`, is SPDX 3.0. Its spec version
   comes from a `CreationInfo` whose `specVersion` starts with `3.`, so a
   document without one is refused.
2. **Normalization.** Each `software_Package` is a component.
   - Its fields are `name`, `software_packageVersion`, and the package URL:
     `software_packageUrl`, or else a `packageUrl` external identifier.
   - Its license is the concluded one, else the declared one, read through
     its license relationships. A listed license gives its SPDX identifier
     or name, a license expression gives its expression, and a custom
     license gives its name. NoAssertion and None give nothing.
   - A root element of an SBOM without a package URL is the scanned source,
     as SPDX 2's document root is, and is not a component.
3. **Format.** SPDX 2.x and 3.0 are both the `spdx` format, told apart by
   `spec_version`. One replaces the other on an artifact, as an SPDX 2.x
   document replaces an earlier one.
4. **Bounds.** The existing 16 MiB and 20,000-component bounds apply. The
   graph is bounded at eight elements per component, and each list in an
   element is bounded too.

## Consequences

- Stock syft's SPDX 3.0 output attaches, normalizes and is served as sent.
- Only the JSON-LD serialization is accepted. Other RDF serializations and
  profiles beyond software packages are not read.
- Evidence: `TestSBOMsFromStockSyftAttachToArtifacts` attaches syft's SPDX
  2.3, SPDX 3.0 and CycloneDX documents. Against the parent commit, the
  SPDX 3.0 document was refused (400).
