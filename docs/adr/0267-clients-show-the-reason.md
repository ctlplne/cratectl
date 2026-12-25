# 0267. Clients show the reason of a refusal

Status: accepted.

## Problem

cratectl writes a reason and an advice for every refusal. Most package clients did not
show them. ORAS, Docker, Helm, Maven and dotnet printed a status alone, and npm printed
`[object Object]`. People saw `403 Forbidden` and had to ask an administrator why.

## Decision

Each protocol gets an error in the form that its clients print:

| Address | Form | What people see |
| --- | --- | --- |
| `/v2/` | the error list of the OCI distribution specification | `denied: …` in ORAS, Docker, Podman and Helm |
| `/npm/` | `{"error": "…"}` | the text behind npm's status |
| `/maven/` | problem details, RFC 9457 | `detail=…` in Maven 3.9.10 and later |
| `/composer/` | `warning` beside the error | `Warning from …` |
| `/nuget/` | the header `X-NuGet-Warning` | `warn : …` |
| `/conan/` | the list of Conan's own servers | the text behind the status |
| `/puppet/`, `/chef/` | the forms of the Forge and of a Chef server | the message |
| `/vcs/`, `/bower/`, `/rubygems/`, `/nix/` | plain text | `remote: …` in Git, the text in gem and Nix |

Cargo, Go, pub, Swift, Ansible, Hugging Face, Git LFS, LuaRocks and Skills had their
forms already. The management API and plain files keep `{"error": {"code", "action"}}`.
Every form carries the same code beside the text.

## Consequences

- Conan repeats a request after every status from 500 on, and then says only that it
  gave up. For Conan a repository or a disk without room is therefore a `403`.
- pip, twine, Gradle, apt, dnf and R print the status alone, whatever a server sends.
  `twine --verbose` shows the body.
- A script that read cratectl's own form at one of these addresses has to read the
  protocol's form now.
