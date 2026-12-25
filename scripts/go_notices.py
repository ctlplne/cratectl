#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Collect the license texts of all Go code that is linked into our programs,
and give the programs a copy of our own license.

Without arguments it writes the notices. With --check it fails when they are
out of date, which happens when a dependency is added, removed or updated.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
LEGAL = re.compile(r'(licen[cs]e|copying|notice|patents|authors|unlicense)([.-].*)?', re.I)
CODE = re.compile(r'\.(go|s|c|h|py|sh)$', re.I)
PLATFORMS = [(system, machine) for system in ('linux', 'darwin', 'windows') for machine in ('amd64', 'arm64')]
# Each notices file, the module that it belongs to and the programs that it covers.
OUTPUTS = {
    'internal/notices/third-party-notices.txt': ('.', ('./cmd/cratectl', './cmd/cratectld'), 'cratectl and cratectld'),
    'integrations/terraform/THIRD-PARTY-NOTICES.txt': ('integrations/terraform', ('.',), 'the Terraform provider for cratectl'),
    'integrations/mcp/THIRD-PARTY-NOTICES.txt': ('integrations/mcp', ('.',), 'the MCP server for cratectl'),
}


# The Go command embeds only files beside a package, so our license is copied.
OWN = 'internal/notices/license.txt'


def go():
    installed = ROOT / '.cache/go/bin/go'
    return str(installed) if installed.is_file() else 'go'


def packages(module, programs):
    """Yield every package that a program links on any supported platform."""
    for system, machine in PLATFORMS:
        environment = dict(os.environ, GOOS=system, GOARCH=machine, CGO_ENABLED='0', GOTOOLCHAIN='local', GOWORK='off')
        listed = subprocess.check_output([go(), 'list', '-mod=readonly', '-deps', '-json=ImportPath,Dir,Standard,Module', *programs],
                                         cwd=ROOT / module, env=environment, text=True, timeout=300)
        decoder, at = json.JSONDecoder(), 0
        while listed[at:].strip():
            at += len(listed[at:]) - len(listed[at:].lstrip())
            package, at = decoder.raw_decode(listed, at)
            yield package


def legal_files(directory):
    return sorted(path for path in directory.iterdir() if path.is_file() and LEGAL.fullmatch(path.name) and not CODE.search(path.name))


def collect(module, programs):
    """Map the name of each component to its license files.

    A module can carry code from elsewhere with a license of its own, beside
    that code. So the folder of each linked package is read too, not only the
    root of its module.
    """
    found, own = {}, set()
    for package in packages(module, programs):
        if package.get('Standard'):
            continue
        source, directory = package['Module'], Path(package['Dir'])
        if directory.is_relative_to(ROOT) and not directory.is_relative_to(ROOT / '.cache'):
            own.add(directory)
            continue
        if source.get('Replace'):
            raise SystemExit(f'{source["Path"]} is replaced; decide how to name it in the notices')
        root = Path(source['Dir'])
        files = found.setdefault(f'{source["Path"]} {source["Version"]}', {})
        while True:
            for path in legal_files(directory):
                files[path.relative_to(root).as_posix()] = path
            if directory == root:
                break
            directory = directory.parent
        if not any(re.match(r'(licen[cs]e|copying|unlicense)', name, re.I) for name in files):
            raise SystemExit(f'{source["Path"]} has no license file')
    sdk = Path(subprocess.check_output([go(), 'env', 'GOROOT'], cwd=ROOT, text=True, timeout=30).strip())
    version, = re.findall(r'^go (\S+)$', (ROOT / 'go.mod').read_text(encoding='utf-8'), re.M)
    found[f'Go standard library and runtime {version}'] = {name: sdk / name for name in ('LICENSE', 'PATENTS')}
    if any(directory.is_relative_to(ROOT / 'third_party/go-zstd') for directory in own):
        found['Zstandard decoder from the Go project (third_party/go-zstd)'] = {'LICENSE': ROOT / 'third_party/go-zstd/LICENSE'}
    if module == '.':
        found['Unicode data tables (third_party/UNICODE.md)'] = {'Unicode-3.0.txt': ROOT / 'third_party/licenses/Unicode-3.0.txt'}
    return found


def render(title, found):
    """Print each distinct text once, under the names of all that use it."""
    texts = {}
    for component in sorted(found, key=str.lower):
        for name, path in sorted(found[component].items()):
            text = path.read_text(encoding='utf-8').replace('\r\n', '\n').strip('\n')
            texts.setdefault(text, []).append(f'{component}: {name}')
    lines = [f'Third-party notices for {title}', '',
             'These programs contain the components below. Each keeps its own license.',
             'Written by scripts/go_notices.py. Do not edit.', '', 'Components:']
    lines += [f'  {component}' for component in sorted(found, key=str.lower)]
    for text, users in texts.items():
        lines += ['', '=' * 72, *users, '-' * 72, text]
    return '\n'.join(lines) + '\n'


def main():
    check = sys.argv[1:] == ['--check']
    if sys.argv[1:] and not check:
        raise SystemExit('usage: go_notices.py [--check]')
    stale = []
    contents = {OWN: (ROOT / 'LICENSE').read_text(encoding='utf-8')}
    contents |= {name: render(title, collect(module, programs)) for name, (module, programs, title) in OUTPUTS.items()}
    for name, content in contents.items():
        path = ROOT / name
        if check:
            if not path.is_file() or path.read_text(encoding='utf-8') != content:
                stale.append(name)
        else:
            path.write_text(content, encoding='utf-8', newline='\n')
            print(name, len(content))
    if stale:
        raise SystemExit('run python3 scripts/go_notices.py; out of date: ' + ', '.join(stale))


if __name__ == '__main__':
    main()
