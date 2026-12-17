#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Print each test's outcome from `go test -json` output, with output only
for tests that did not pass. A skip or a missing result fails: skips never
count as passes."""

import json
import sys

MAX_LINES = 400


def outcomes(lines):
    """Returns (test, action, elapsed, output) in completion order."""
    output, results = {}, []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        test, action = event.get('Test'), event.get('Action')
        if not test:
            continue
        if action == 'output':
            kept = output.setdefault(test, [])
            if len(kept) < MAX_LINES:
                kept.append(event.get('Output', ''))
        elif action in ('pass', 'fail', 'skip'):
            kept = output.pop(test, [])
            results.append((test, action, float(event.get('Elapsed') or 0), '' if action == 'pass' else ''.join(kept)))
    return results


def main(argv):
    if len(argv) != 3:
        raise SystemExit('usage: go_test_outcomes.py GO_TEST_JSON EXPECTED_PREFIX')
    with open(argv[1], encoding='utf-8', errors='replace') as source:
        results = outcomes(source)
    for test, action, elapsed, text in results:
        print(f'--- {action.upper()}: {test} ({elapsed:.2f}s)')
        if text:
            print(text, end='' if text.endswith('\n') else '\n')
    top = [r for r in results if '/' not in r[0]]
    if not top or any(not r[0].startswith(argv[2]) for r in top):
        print('no matching top-level test result', file=sys.stderr)
        return 1
    if any(action != 'pass' for _, action, _, _ in results):
        return 1
    print(f'PASS: {len(top)} tests, 0 failures, 0 skips')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
