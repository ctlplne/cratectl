# SPDX-License-Identifier: BUSL-1.1
"""Install the pinned JDK 21 on a GitHub runner, in place of actions/setup-java.

That action takes the newest build that Adoptium's API offers and checks no
digest. On 2026-12-24 Adoptium took the API offline during a security incident,
which failed a campaign. This script fetches the release file that sandbox_tools
pins by SHA-256 and exports JAVA_HOME and PATH to the later steps of the job.
"""
import os
import subprocess
import sys

import sandbox_tools

ARCHITECTURES = {'X64': 'amd64', 'ARM64': 'arm64'}


def install(architecture, destination, opener=None):
    url, digest = sandbox_tools.PINS['jdk'][1][architecture]
    data = sandbox_tools.fetch(url, digest, *([opener] if opener else []))
    sandbox_tools.unpack_tree(data, destination)
    return destination


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_OS') != 'Linux':
        raise SystemExit('This installs a JDK only on a Linux GitHub runner.')
    home = install(ARCHITECTURES[os.environ['RUNNER_ARCH']], os.path.join(os.environ['RUNNER_TEMP'], 'pinned-jdk-21'))
    subprocess.run([os.path.join(home, 'bin/java'), '-version'], check=True)
    with open(os.environ['GITHUB_ENV'], 'a') as out:
        out.write('JAVA_HOME=%s\n' % home)
    with open(os.environ['GITHUB_PATH'], 'a') as out:
        out.write(os.path.join(home, 'bin') + '\n')


if __name__ == '__main__':
    sys.exit(main())
