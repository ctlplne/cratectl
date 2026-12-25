# 0252. Carry the licenses of linked code inside each program

Status: accepted.

## Problem

Our programs contain about thirty Go modules, the Go runtime, a decoder copied
from the Go project and Unicode tables. Their licenses ask that the text goes
with every copy. Only the console's libraries had that. The Linux archives,
images and offline media held the programs without the other texts.

## Decision

`scripts/go_notices.py` asks the Go command which packages our programs link on
Linux, macOS and Windows, on both architectures. It reads the license and notice
files of each module and of each linked folder within it, because a module can
carry code from elsewhere with a license of its own. Equal texts appear once.

The result is a file in `internal/notices` that both programs embed. `cratectl
licenses` and `cratectld licenses` print it, and the second adds the console's.
So the texts go wherever a program goes, and no archive or image format changes.
The Terraform provider and the MCP server have a file each beside their source.

`make lint` fails when the files are out of date. The Linux packager reads the
modules from each finished program and refuses one with a module that the
notices do not name.

## Consequences

Every change of a dependency needs a run of the script, a Dependabot update
included. This collects texts. It gives no opinion on whether licenses agree.

On 2026-12-25 the owner chose cratectl's own license. The script copies `LICENSE`
beside the notices, and both programs print it first.
