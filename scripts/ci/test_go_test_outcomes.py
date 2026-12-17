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


if __name__ == '__main__':
    unittest.main()
