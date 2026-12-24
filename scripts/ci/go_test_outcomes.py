#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Print each test's outcome from `go test -json` output, with output only
for tests that did not pass, so per-test evidence reaches CI logs without
the logs of passing tests.

    go_test_outcomes.py GO_TEST_JSON EXPECTED_PREFIX
        Every top-level test must start with EXPECTED_PREFIX and pass; a
        skip or a missing result fails. Skips never count as passes.
    go_test_outcomes.py --packages GO_TEST_JSON
        Reports top-level tests and package results of a multi-package run;
        any failed test or package, or no result at all, fails. Skips are
        listed as SKIP, never as passes."""

import json
import sys

MAX_LINES = 400


def outcomes(lines):
    """Returns (test, action, elapsed, output) in completion order."""
    return report(lines)['tests']


def report(lines):
    """Reads go test -json events: tests (package-qualified when there are
    several packages), package results, and tests left without a result."""
    output, tests, packages, package_output = {}, [], [], {}
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        package, test, action = event.get('Package', ''), event.get('Test'), event.get('Action')
        if not test:
            if action == 'output':
                kept = package_output.setdefault(package, [])
                kept.append(event.get('Output', ''))
                del kept[:-MAX_LINES]
            elif action in ('pass', 'fail', 'skip'):
                packages.append((package, action, float(event.get('Elapsed') or 0), '' if action == 'pass' else ''.join(package_output.get(package, []))))
            continue
        key = (package, test)
        if action == 'output':
            kept = output.setdefault(key, [])
            if len(kept) < MAX_LINES:
                kept.append(event.get('Output', ''))
        elif action in ('pass', 'fail', 'skip'):
            kept = output.pop(key, [])
            # A passing test shows only that a public journey was repeated.
            shown = [line for line in kept if ': REPEATED: ' in line] if action == 'pass' else kept
            tests.append((test, action, float(event.get('Elapsed') or 0), ''.join(shown), package))
    unfinished = [(test, ''.join(kept), package) for (package, test), kept in output.items()]
    return {'tests': [t[:4] for t in tests], 'qualified': tests, 'packages': packages, 'unfinished': unfinished}


def show(text):
    if text:
        print(text, end='' if text.endswith('\n') else '\n')


def strict(path, prefix):
    with open(path, encoding='utf-8', errors='replace') as source:
        results = outcomes(source)
    for test, action, elapsed, text in results:
        print(f'--- {action.upper()}: {test} ({elapsed:.2f}s)')
        show(text)
    top = [r for r in results if '/' not in r[0]]
    if not top or any(not r[0].startswith(prefix) for r in top):
        print('no matching top-level test result', file=sys.stderr)
        return 1
    if any(action != 'pass' for _, action, _, _ in results):
        return 1
    print(f'PASS: {len(top)} tests, 0 failures, 0 skips')
    return 0


def packages(path):
    with open(path, encoding='utf-8', errors='replace') as source:
        result = report(source)
    counts = {}
    for test, action, elapsed, text, package in result['qualified']:
        if '/' in test:
            if action != 'pass':
                print(f'--- {action.upper()}: {test} ({elapsed:.2f}s) [{package}]')
                show(text)
            continue
        counts.setdefault(package, {'pass': 0, 'fail': 0, 'skip': 0})[action] += 1
        print(f'--- {action.upper()}: {test} ({elapsed:.2f}s) [{package}]')
        show(text)
    for test, text, package in result['unfinished']:
        print(f'--- UNFINISHED: {test} [{package}]')
        show(text)
    failed = bool(result['unfinished'])
    for package, action, elapsed, text in result['packages']:
        c = counts.get(package, {'pass': 0, 'fail': 0, 'skip': 0})
        print(f'{action.upper()} {package} ({elapsed:.2f}s): {c["pass"]} passed, {c["fail"]} failed, {c["skip"]} skipped')
        if action == 'fail':
            failed = True
            show(text)
    if not result['packages'] or any(action == 'fail' for _, action, _, _, _ in result['qualified']):
        failed = True
    return 1 if failed else 0


def main(argv):
    if len(argv) == 3 and argv[1] == '--packages':
        return packages(argv[2])
    if len(argv) == 3:
        return strict(argv[1], argv[2])
    raise SystemExit(__doc__)


if __name__ == '__main__':
    sys.exit(main(sys.argv))
