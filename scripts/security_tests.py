#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check and run the tests listed for each security area of GOAL.md section 18.

check   every area has tests, and every test exists.
run     run them all, and fail if one fails, is skipped or cannot run here.
"""
import collections
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LIST = ROOT / 'docs/qualification/security-tests.json'
# The areas that GOAL.md section 18 names, in its order.
AREAS = ('Broken object-level authorization', 'Cross-tenant storage, cache and search leakage',
         'Token and signed-link expiry and revocation', 'Replay', 'Redirect and SSRF behavior', 'Archive handling',
         'Signature and trust substitution', 'Policy races', 'Quarantine bypass', 'Secret exposure',
         'Plugin and scanner isolation', 'Excessive resource use')


def locate(root, names):
    """Find each test's files: name -> [(package, tag, systems)]."""
    found = collections.defaultdict(list)
    for path in sorted(p for top in ('cmd', 'internal') for p in (root / top).rglob('*_test.go')):
        text = path.read_text()
        tests = set(re.findall(r'^func (Test\w+)\(', text, re.M)) & names
        if not tests:
            continue
        build = re.match(r'//go:build ([^\n]+)\n', text)
        constraint = build[1] if build else ''
        linux = path.name.endswith('_linux_test.go') or constraint == 'linux'
        for name in tests:
            found[name].append(('./' + path.parent.relative_to(root).as_posix(), 'integration' if 'integration' in constraint else '', linux))
    return found


def check(root=ROOT, document=None):
    document = document or json.loads(LIST.read_text())
    errors = []
    if tuple(a['area'] for a in document['areas']) != AREAS:
        errors.append('the areas differ from GOAL.md section 18')
    for area in document['areas']:
        if not area['tests'] or not area['shows']:
            errors.append(area['area'] + ': no tests')
    names = {name for area in document['areas'] for name in area['tests']}
    found = locate(root, names)
    errors += [name + ': no such test' for name in sorted(names - set(found))]
    return errors, found


def run(found):
    groups, elsewhere = collections.defaultdict(set), []
    for name, places in found.items():
        for package, tag, linux in places:
            if linux and platform.system() != 'Linux':
                elsewhere.append(name)
            else:
                groups[package, tag].add(name)
    problems = [name + ': runs on Linux only' for name in elsewhere]
    for (package, tag), names in sorted(groups.items()):
        command = [os.environ.get('GO', 'go'), 'test', '-count=1', '-timeout=60m', '-json', '-run', '^(' + '|'.join(sorted(names)) + ')$']
        output = subprocess.run(command + (['-tags', tag] if tag else []) + [package], cwd=ROOT, stdout=subprocess.PIPE, text=True).stdout
        outcomes, logs = {}, collections.defaultdict(list)
        for line in output.splitlines():
            event = json.loads(line) if line.startswith('{') else {}
            if event.get('Test') and event.get('Action') in ('pass', 'fail', 'skip'):
                outcomes[event['Test']] = event['Action']
            elif event.get('Action') == 'output':
                logs[event.get('Test', '').split('/')[0]].append(event['Output'])
        for name in sorted(names):
            if outcomes.get(name) != 'pass':
                problems.append(f'{package} {name}: {outcomes.get(name, "did not run")}')
                print(''.join((logs[name] or logs[''])[-40:]), end='', flush=True)
        print(f'{package}{" (" + tag + ")" if tag else ""}: {sum(outcomes.get(n) == "pass" for n in names)} of {len(names)} passed', flush=True)
    return problems


def main():
    if sys.argv[1:] not in (['check'], ['run']):
        raise SystemExit(__doc__)
    problems, found = check()
    if not problems and sys.argv[1] == 'run':
        problems = run(found)
    if problems:
        raise SystemExit('Security tests:\n' + '\n'.join(problems))
    print(f'PASS: {len(found)} security tests over {len(AREAS)} areas ' + ('exist' if sys.argv[1] == 'check' else 'passed'))


if __name__ == '__main__':
    main()
