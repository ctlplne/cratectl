# 0253. Let selectors grant Composer, Conan, Hugging Face and Terraform packages

Status: accepted. Extends ADR 0251.

## Problem

Restricted repositories of these four formats could be given to an actor whole
or not at all. Each has clients that name one package in every request that an
installation needs.

## Decision

1. A request that names one package carries a path that begins with its name:

| Request | Path |
| --- | --- |
| Composer metadata, tagged or development | `acme/words/` |
| a Composer archive | `acme/words/1.0.0` |
| any request for a Conan reference | `words/1.0.0/_/_`, with user and channel |
| any request for a model or a dataset | `models/acme/words/`, `datasets/acme/words/` |
| a Terraform module | `modules/acme/words/aws/`, then the version |
| a Terraform provider, also through the mirror | `providers/words/`, then the version |

2. A provider's namespace is the name of the repository or group that is asked.
   It would differ between a repository and its group, so the path leaves it out.
3. A reader with any selector may read Composer's `packages.json`, Conan's ping
   and login, and the Hub's answer about the caller. They name no package.
4. The Hub names a new model only in the body of its creation. A writer with any
   writable selector may send one. The path is set from the body before anything
   is stored.
5. A sealed link of Terraform or of a Hub upload gets its path from what was
   sealed, and the selection is checked again when the link is used.
6. Searches and lists stay closed.

## Consequences

- A selector already stored on such a repository granted nothing before this
  change and now grants what it says. Review those before upgrading.
- Conan resolves version ranges with a search, so a selected reader needs exact
  versions.
- Helm and RubyGems read one index of the whole repository. A selection there
  needs an index of its own for each reader and remains to be built. So do the
  other formats.
