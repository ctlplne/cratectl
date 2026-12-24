# Licensing record — local engineering only

The approved sibling structure was inspected read-only at
`../ctlplne-probectl/probectl/LICENSE` on 2026-10-28: BUSL-1.1 core, MPL-2.0 client
trees, commercial code isolated under `ee/`, and four-year conversion per release.
cratectl will follow that tree structure. There is currently no commercial code.

The sibling Additional Use Grant refers to license-key functionality. cratectl's
goal explicitly prohibits core entitlement requirements, so that clause must
not be copied into cratectl as a new core runtime restriction. The exact cratectl
grant needs owner approval before distribution. Pending text does not block
engineering. No publication is authorized by this run.

Proposed parameters, not approved legal terms: certctl LLC as licensor; cratectl
core as Licensed Work; production permission for customer deployments and their
service providers; no core usage caps; MPL-2.0 conversion four years after each
release publication. Hosting/competitive-product restrictions require exact
owner-approved wording. Do not silently finalize a grant.

Core source uses the intended `BUSL-1.1` identifier; public protocol/SDK code,
when introduced under `pkg/`, `proto/` and `examples/`, uses MPL-2.0. The Go
client SDK `pkg/cratectl` is the first such code. Every file carries the
MPL-2.0 identifier, the directory ships the MPL-2.0 text (the same verified
copy as the integrations, sha256
3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04), and the SDK
imports only the Go standard library, never core packages. The architecture
check enforces all three. The cratectl binaries do not include the SDK, so
their notices are unchanged; the SDK is distributed as source with its
LICENSE. Third-party
dependencies retain their own licenses. This record is an explicit distribution
hold, not a license check inside core. Shipping LICENSE text and notices remains
open under LEGAL.GRANT.

The npm semantic-version parser adds `github.com/Masterminds/semver/v3` v3.4.0
(MIT). Its upstream license is retained at
`third_party/licenses/Masterminds-semver-LICENSE.txt`; dependency/source and
binary notice inventory remains part of the distribution gate.

Python index/intake parsing adds `golang.org/x/net` v0.62.0 (BSD-3-Clause) and
`github.com/aquasecurity/go-pep440-version` v0.0.1 (Apache-2.0), with runtime
dependencies `github.com/aquasecurity/go-version` v0.0.1 (Apache-2.0) and
`golang.org/x/xerrors` (BSD-3-Clause). Their license texts are retained under
`third_party/licenses/`; no third-party license is replaced by the core identifier.

SAML sign-in (ADR 0144) adds `github.com/russellhaering/gosaml2` v0.12.0 and
`github.com/russellhaering/goxmldsig` v1.6.1 (Apache-2.0), with runtime
dependencies `github.com/beevik/etree` v1.8.1 (BSD-2-Clause),
`github.com/jonboulle/clockwork` v0.5.0 (Apache-2.0) and
`github.com/mattermost/xml-roundtrip-validator` v0.1.0 (Apache-2.0). Their
license texts are retained under `third_party/licenses/`.

Debian package inspection adds `github.com/ulikunitz/xz` v0.5.18
(BSD-3-Clause) for xz-compressed control members, dpkg's default. Its license
text is retained at `third_party/licenses/ulikunitz-xz-LICENSE.txt`.

Directory (LDAP) authentication adds `github.com/go-ldap/ldap/v3` v3.4.15 (MIT)
with its runtime dependencies `github.com/go-asn1-ber/asn1-ber` v1.5.8 (MIT),
`github.com/Azure/go-ntlmssp` v0.1.1 (MIT), `github.com/google/uuid` v1.6.0
(BSD-3-Clause) and `golang.org/x/crypto` v0.60.0 (BSD-3-Clause). Their license
texts are retained under `third_party/licenses/`.

The local Terraform/OpenTofu provider under `integrations/terraform` uses
MPL-2.0. Its separate Go module pins Terraform Plugin Framework v1.19.0. The
framework's license is retained at
`third_party/licenses/terraform-plugin-framework-LICENSE.txt`. Provider
distribution and its complete dependency notices remain under the release gate.

The local MCP adapter under `integrations/mcp` uses MPL-2.0. Its separate Go
module pins the upstream MCP Go SDK v1.8.0. The SDK license records an
Apache-2.0 transition with earlier MIT contributions. The tagged license text
is retained at `third_party/licenses/modelcontextprotocol-go-sdk-LICENSE.txt`.

The conformance suite under `integrations/conformance` uses MPL-2.0 as well, so that
authors of adapters and gateways can copy and extend it. It is plain Python without
dependencies.
