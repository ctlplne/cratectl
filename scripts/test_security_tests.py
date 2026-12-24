# SPDX-License-Identifier: BUSL-1.1
"""The security list must name real tests for every area, and none may be passed over."""
import copy
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import security_tests


class SecurityList(unittest.TestCase):
    def setUp(self):
        self.document = json.loads(security_tests.LIST.read_text())

    def test_missing_tests_and_areas_are_refused(self):
        self.assertEqual(security_tests.check()[0], [])
        renamed = copy.deepcopy(self.document)
        renamed['areas'][0]['tests'] = ['TestThatNobodyWrote']
        self.assertIn('TestThatNobodyWrote: no such test', security_tests.check(document=renamed)[0])
        empty = copy.deepcopy(self.document)
        empty['areas'][3]['tests'] = []
        self.assertIn('Replay: no tests', security_tests.check(document=empty)[0])
        short = copy.deepcopy(self.document)
        short['areas'].pop()
        self.assertTrue(security_tests.check(document=short)[0])

    def test_skipped_failed_missing_and_foreign_tests_are_not_passed(self):
        found = {'TestA': [('./internal/a', '', False)], 'TestB': [('./internal/a', '', False)], 'TestC': [('./internal/a', '', False)],
                 'TestD': [('./internal/a', '', False)], 'TestE': [('./cmd/e', '', True)]}
        events = ''.join(json.dumps({'Test': name, 'Action': action}) + '\n' for name, action in (('TestA', 'pass'), ('TestB', 'skip'), ('TestC', 'fail')))
        with mock.patch.object(security_tests.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, stdout=events)), \
                mock.patch.object(security_tests.platform, 'system', return_value='Darwin'):
            self.assertEqual(security_tests.run(found), ['TestE: runs on Linux only', './internal/a TestB: skip', './internal/a TestC: fail', './internal/a TestD: did not run'])

    def test_build_constraints_are_read(self):
        with tempfile.TemporaryDirectory(prefix='cratectl-security-') as directory:
            root = pathlib.Path(directory)
            (root / 'internal/a').mkdir(parents=True)
            (root / 'cmd').mkdir()
            (root / 'internal/a/a_test.go').write_text('package a\nfunc TestA(t *testing.T) {}\n')
            (root / 'internal/a/b_test.go').write_text('//go:build integration\n\npackage a\nfunc TestB(t *testing.T) {}\n')
            (root / 'internal/a/c_linux_test.go').write_text('package a\nfunc TestC(t *testing.T) {}\n')
            self.assertEqual(security_tests.locate(root, {'TestA', 'TestB', 'TestC'}),
                             {'TestA': [('./internal/a', '', False)], 'TestB': [('./internal/a', 'integration', False)], 'TestC': [('./internal/a', '', True)]})


if __name__ == '__main__':
    unittest.main()
