#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The Conda CI artifact must prove exact tests without exposing test output."""

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import conda_proxy_evidence as evidence


def events():
    rows = []
    for name in evidence.TESTS:
        rows.append({'Action': 'run', 'Package': evidence.PACKAGE, 'Test': name})
        rows.append({'Action': 'output', 'Package': evidence.PACKAGE, 'Test': name,
                     'Output': 'private runner output must never reach the report'})
        rows.append({'Action': 'pass', 'Package': evidence.PACKAGE, 'Test': name})
    rows.append({'Action': 'pass', 'Package': evidence.PACKAGE})
    return rows


def encoded(rows):
    return b''.join(json.dumps(row).encode() + b'\n' for row in rows)


class CondaProxyEvidenceTests(unittest.TestCase):
    def test_exact_normal_and_race_report_is_closed_and_source_linked(self):
        candidate = 'a' * 40
        source = lambda path: ('source:' + path).encode()
        phase = evidence.parse_phase(encoded(events()))
        self.assertNotIn('private runner output', json.dumps(phase))
        report = {
            'schema': 1, 'profile': 'cratectl-conda-proxy-native-v1', 'candidate': candidate,
            'run_id': '12345', 'runner_os': 'Linux', 'runner_arch': 'X64', 'status': 'passed',
            'source_dirty': False, 'source_sha256': {path: evidence.digest(source(path)) for path in evidence.FILES},
            'daemon_sha256': 'b' * 64,
            'daemon_build': {'vcs.revision': candidate, 'vcs.modified': 'false', 'GOOS': 'linux', 'GOARCH': 'amd64'},
            'client_version': '2.9.0', 'client_sha256': evidence.PINS['X64'][1],
            'postgres_version_num': 160016, 'phases': {'normal': phase, 'race': phase},
            'goal_complete': False, 'broad_readiness': False, 'limits': evidence.LIMITS,
        }
        self.assertIs(evidence.validate(report, source), report)
        for change in (
                lambda item: item['source_sha256'].update({evidence.FILES[0]: '0' * 64}),
                lambda item: item['daemon_build'].update({'vcs.modified': 'true'}),
                lambda item: item['phases'].pop('race'),
                lambda item: item.update(client_sha256='0' * 64),
                lambda item: item.update(raw_output='not exportable')):
            changed = copy.deepcopy(report)
            change(changed)
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.validate(changed, source)

    def test_skips_failures_missing_tests_and_unbounded_logs_are_not_passes(self):
        good = events()
        for changed in (
                good[:-1],
                [row for row in good if not (row['Action'] == 'run' and row.get('Test') == evidence.TESTS[1])],
                [{**row, 'Action': 'skip'} if row.get('Test') == evidence.TESTS[0] and row['Action'] == 'pass'
                 else row for row in good],
                [{**row, 'Test': 'TestOther'} if row.get('Test') == evidence.TESTS[0] and row['Action'] == 'run'
                 else row for row in good],
        ):
            with self.subTest(rows=changed), self.assertRaises(ValueError):
                evidence.parse_phase(encoded(changed))
        with self.assertRaises(ValueError):
            evidence.parse_phase(b'x' * (evidence.MAX_LOG + 1))

    def test_workflow_keeps_raw_events_private_and_uploads_only_bounded_report(self):
        workflow = (evidence.ROOT / '.github/workflows/conda-proxy.yml').read_text()
        self.assertIn('go test -json -count=1 -tags=integration', workflow)
        self.assertIn('go test -json -race -count=1 -tags=integration', workflow)
        for mode in ('normal', 'race'):
            self.assertIn(f'> .private/ci-conda-{mode}.jsonl 2> .private/ci-conda-{mode}.stderr', workflow)
        upload = workflow.split('      - uses: actions/upload-artifact@v7')[-1]
        self.assertIn('path: .cache/ci-conda-proxy.json', upload)
        self.assertNotIn('.private/', upload)
        self.assertIn('if-no-files-found: error', upload)


if __name__ == '__main__':
    unittest.main()
