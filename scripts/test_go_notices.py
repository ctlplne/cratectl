#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1

from pathlib import Path
import tempfile
import unittest

import go_notices
from package_linux import require_notices


class NoticesTests(unittest.TestCase):
    def test_equal_texts_are_printed_once_under_every_name(self):
        with tempfile.TemporaryDirectory(prefix='cratectl-notices-') as folder:
            one, two, other = (Path(folder) / name for name in ('one', 'two', 'other'))
            one.write_text('Same text\n')
            two.write_bytes(b'Same text\r\n\r\n')
            other.write_text('Other text\n')
            text = go_notices.render('a program', {'b v1': {'LICENSE': one}, 'a v2': {'LICENSE': two, 'NOTICE': other}})
        self.assertEqual(text.count('Same text'), 1)
        self.assertIn('a v2: LICENSE\nb v1: LICENSE\n', text)
        self.assertIn('Other text', text)

    def test_license_files_are_told_from_code(self):
        with tempfile.TemporaryDirectory(prefix='cratectl-notices-') as folder:
            for name in ('LICENSE', 'LICENSE.txt', 'LICENSE-MIT', 'NOTICE', 'COPYING', 'license.go', 'README.md', 'licenses_test.go'):
                (Path(folder) / name).write_text('x')
            found = [path.name for path in go_notices.legal_files(Path(folder))]
        self.assertEqual(found, ['COPYING', 'LICENSE', 'LICENSE-MIT', 'LICENSE.txt', 'NOTICE'])

    def test_a_second_license_inside_a_module_is_found(self):
        text = (go_notices.ROOT / 'internal/notices/third-party-notices.txt').read_text(encoding='utf-8')
        self.assertRegex(text, r'github\.com/klauspost/compress v\S+: internal/snapref/LICENSE\n')

    def test_a_program_with_an_unnamed_module_is_refused(self):
        notices = 'Components:\n  example.test/a v1.0.0\n\n' + '=' * 72 + '\nexample.test/b v1.0.0: LICENSE\n'
        a, b = '\tdep\texample.test/a\tv1.0.0\th1:x=', '\tdep\texample.test/b\tv1.0.0\th1:y='
        require_notices('cratectl', ['cratectl: go1.27.5', a], notices)
        with self.assertRaisesRegex(ValueError, 'example.test/b v1.0.0'):
            require_notices('cratectl', [a, b], notices)
        with self.assertRaisesRegex(ValueError, 'no linked modules'):
            require_notices('cratectl', ['cratectl: go1.27.5'], notices)


if __name__ == '__main__':
    unittest.main()
