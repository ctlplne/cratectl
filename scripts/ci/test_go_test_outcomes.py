# SPDX-License-Identifier: BUSL-1.1
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import go_test_outcomes as outcomes


def events(*records):
    return '\n'.join(json.dumps(r) for r in records) + '\n'


class OutcomesTest(unittest.TestCase):
    def run_main(self, text):
        with tempfile.NamedTemporaryFile('w', delete=False, suffix='.json') as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = outcomes.main(['go_test_outcomes.py', f.name, 'TestCocoaPods'])
        return code, printed.getvalue()

    def test_passes_print_no_output(self):
        code, printed = self.run_main(events(
            {'Action': 'run', 'Test': 'TestCocoaPodsA'},
            {'Action': 'output', 'Test': 'TestCocoaPodsA', 'Output': 'token=secret\n'},
            {'Action': 'pass', 'Test': 'TestCocoaPodsA', 'Elapsed': 1.5},
            {'Action': 'pass', 'Package': 'p', 'Elapsed': 2}))
        self.assertEqual(code, 0)
        self.assertNotIn('secret', printed)
        self.assertIn('--- PASS: TestCocoaPodsA (1.50s)', printed)
        self.assertIn('PASS: 1 tests, 0 failures, 0 skips', printed)

    def test_failures_and_skips_fail_with_their_output(self):
        for action in ('fail', 'skip'):
            code, printed = self.run_main(events(
                {'Action': 'output', 'Test': 'TestCocoaPodsB', 'Output': 'pod install failed\n'},
                {'Action': action, 'Test': 'TestCocoaPodsB', 'Elapsed': 3}))
            self.assertEqual(code, 1, action)
            self.assertIn('pod install failed', printed)

    def test_no_or_unexpected_results_fail(self):
        self.assertEqual(self.run_main('not json\n')[0], 1)
        self.assertEqual(self.run_main(events({'Action': 'pass', 'Test': 'TestOther', 'Elapsed': 1}))[0], 1)


class PackagesTest(unittest.TestCase):
    def run_packages(self, text):
        with tempfile.NamedTemporaryFile('w', delete=False, suffix='.json') as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        printed = io.StringIO()
        with redirect_stdout(printed):
            code = outcomes.main(['go_test_outcomes.py', '--packages', f.name])
        return code, printed.getvalue()

    def test_a_passing_run_lists_tests_and_packages_without_their_logs(self):
        code, printed = self.run_packages(events(
            {'Action': 'output', 'Package': 'p/server', 'Test': 'TestA', 'Output': 'token=secret\n'},
            {'Action': 'output', 'Package': 'p/server', 'Test': 'TestA', 'Output': '    public_journey_integration_test.go:48: REPEATED: TestA failed in attempt 1: transient_upstream_failure in galaxy\n'},
            {'Action': 'pass', 'Package': 'p/server', 'Test': 'TestA', 'Elapsed': 1.5},
            {'Action': 'pass', 'Package': 'p/server', 'Test': 'TestA/sub', 'Elapsed': 0.5},
            {'Action': 'skip', 'Package': 'p/server', 'Test': 'TestB', 'Elapsed': 0},
            {'Action': 'pass', 'Package': 'p/server', 'Elapsed': 2},
            {'Action': 'pass', 'Package': 'p/store', 'Test': 'TestC', 'Elapsed': 1},
            {'Action': 'pass', 'Package': 'p/store', 'Elapsed': 1}))
        self.assertEqual(code, 0)
        self.assertNotIn('secret', printed)
        self.assertNotIn('TestA/sub', printed)
        self.assertIn('REPEATED: TestA failed in attempt 1: transient_upstream_failure in galaxy', printed)
        self.assertIn('--- PASS: TestA (1.50s) [p/server]', printed)
        self.assertIn('--- SKIP: TestB (0.00s) [p/server]', printed)
        self.assertIn('PASS p/server (2.00s): 1 passed, 0 failed, 1 skipped', printed)
        self.assertIn('PASS p/store (1.00s): 1 passed, 0 failed, 0 skipped', printed)

    def test_failures_panics_and_empty_runs_fail(self):
        code, printed = self.run_packages(events(
            {'Action': 'output', 'Package': 'p/server', 'Test': 'TestA', 'Output': 'mix failed\n'},
            {'Action': 'fail', 'Package': 'p/server', 'Test': 'TestA', 'Elapsed': 3},
            {'Action': 'fail', 'Package': 'p/server', 'Elapsed': 3}))
        self.assertEqual(code, 1)
        self.assertIn('mix failed', printed)
        code, printed = self.run_packages(events(
            {'Action': 'output', 'Package': 'p/server', 'Test': 'TestB', 'Output': 'panic: test timed out\n'},
            {'Action': 'output', 'Package': 'p/server', 'Output': 'FAIL\tp/server\t2700s\n'},
            {'Action': 'fail', 'Package': 'p/server', 'Elapsed': 2700}))
        self.assertEqual(code, 1)
        self.assertIn('--- UNFINISHED: TestB [p/server]', printed)
        self.assertIn('panic: test timed out', printed)
        self.assertEqual(self.run_packages('')[0], 1)


if __name__ == '__main__':
    unittest.main()
