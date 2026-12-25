# Licensing record

[LICENSE](../LICENSE) is the binding text. This page explains it and records how
it came about. Where the two differ, LICENSE wins.

## In plain words

- **Production use is free.** Run the core at any size, for your company and its
  affiliates. There is no license key, no meter and no cap.
- **Your own software may go to anyone.** Customers, suppliers and the public may
  download your packages and images from your cratectl, and contributors may
  publish to it. That is not a hosted service.
- **Hosting it for others needs a commercial license.** So does running it for a
  customer as an ongoing service, wherever it runs.
- **Setting it up for a customer is allowed.** Installing, upgrading, migrating or
  repairing a customer's own deployment is project work, as long as the customer
  administers it afterwards.
- **A competing product needs a commercial license.** That is one whose main
  purpose is to store, proxy, manage or distribute packages, images, models or
  other artifacts. Other products may contain cratectl, and then say "Powered by
  cratectl".
- **The name and logo stay visible.** You may show yours beside them.
- **Every release becomes MPL-2.0 four years after it is published.** The dates
  roll: each release has its own. Code that is public before a release contains it
  converts four years after it became public.
- **Client code is MPL-2.0 already:** the Go client in `pkg/`, and the Terraform
  provider, the MCP server and the conformance suite in `integrations/`.

## How it came about

On 2026-12-25 the owner asked for BUSL-1.1 with conversion to MPL-2.0 on a rolling
four years, similar to trstctl. The text follows trstctl's `LICENSE` of 2026-12-13
(commit `99ada6903e`), which was read and not changed. It differs in this:

| trstctl | cratectl | Why |
| --- | --- | --- |
| Condition (c) protects license-key functionality | Left out | The goal forbids license keys in the core, so there is nothing to protect. |
| A patent license that names pending applications on trstctl | Left out | It states facts about trstctl. Whether any concern cratectl is for the owner to say. |
| Terms for a proprietary `ee/` tree | A sentence that no part is proprietary | There is no such tree. |
| Competing products manage certificates, secrets, keys and identities | They store, proxy, manage or distribute artifacts | Each names what the product does. |
| Issuing credentials to your customers' devices is not a hosted service | Delivering your software to your customers or the public is not | The same allowance for this product. |
| Contact by an e-mail address of trstctl | "Contact certctl LLC" | cratectl has no address yet. |

The words of both licenses are the official ones. Tests compare them with the
SPDX list and with the copies in the client trees. They also check the parameters
and that each Go file carries the identifier of its tree. Both programs print
LICENSE with `licenses`, before the third-party notices.

The grant settles the terms. It does not publish anything: releases, images and
packages still need the owner's decision.

## Client code

Protocol integrations and client code use MPL-2.0. The Go client SDK
`pkg/cratectl` was the first such code. Every file carries the
MPL-2.0 identifier, the directory ships the MPL-2.0 text (the same verified
copy as the integrations, sha256
3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04), and the SDK
imports only the Go standard library, never core packages. The architecture
check enforces all three. The cratectl binaries do not include the SDK, so
their notices are unchanged; the SDK is distributed as source with its
LICENSE.

## Third-party code

Third-party dependencies retain their own licenses.

`scripts/go_notices.py` collects the license texts of every Go module that our
programs link on any supported platform, of the Go runtime, and of the code and
tables kept under `third_party/`. `cratectl licenses` and `cratectld licenses`
print them. The Terraform provider and the MCP server keep theirs beside their
source, and a distribution of either must include that file. `make lint` fails
when a dependency changes and the notices do not. Run the script again and
review the difference. The PostgreSQL and base images that a deployment uses
come from their own publishers with their own notices.

The npm semantic-version parser adds `github.com/Masterminds/semver/v3` v3.4.0
(MIT). Its upstream license is retained at
`third_party/licenses/Masterminds-semver-LICENSE.txt`.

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
distribution remains under the release gate.

The local MCP adapter under `integrations/mcp` uses MPL-2.0. Its separate Go
module pins the upstream MCP Go SDK v1.8.0. The SDK license records an
Apache-2.0 transition with earlier MIT contributions. The tagged license text
is retained at `third_party/licenses/modelcontextprotocol-go-sdk-LICENSE.txt`.

The conformance suite under `integrations/conformance` uses MPL-2.0 as well, so that
authors of adapters and gateways can copy and extend it. It is plain Python without
dependencies.
