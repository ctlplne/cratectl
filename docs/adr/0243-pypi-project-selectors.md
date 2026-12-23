# 0243. Let selectors grant PyPI projects

Status: accepted. Extends ADR 0176, ADR 0236 and ADR 0242.

## Problem

A restricted PyPI repository could be given to an actor whole or not at all.

## Decision

A PyPI request that names one project carries a path that begins with its
normalized name:

| Request | Path |
| --- | --- |
| project index | `acme-words/` |
| file, and its metadata | `acme-words/acme_words-1.0.0-py3-none-any.whl` |
| upload | the same, once the form is read |

The selector `acme-words/` grants that project. Python names have no scopes, so a
selector names whole projects; an expression can match a common prefix. The name
of a file is the one that publication checked against the archive.

An upload is a `POST` to the repository's root and names its project only in the
form. A writer with any writable selector there may send one. Its path is set
from the form before anything is published, and the archive must agree with the
form. Until then the upload has a path that no selector matches and that only
this request gets.

The list of all projects and the repository's search name no project and stay
closed. A group passes the path to its members.

## Consequences

A selector already stored on a restricted PyPI repository granted nothing before
this change and now grants what it says. Review those before upgrading.

A selected writer can make the server receive a file, up to the upload limit, and
refuse it. The bytes stay unreferenced and are reclaimed like those of any refused
upload. Tenant search does not show selected projects, because a stored Python
path does not begin with the project. No schema change is needed.
