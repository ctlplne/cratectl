#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1

import hashlib
from pathlib import Path
import re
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


def words(text):
    return ' '.join(text.split())


class LicenseTests(unittest.TestCase):
    """LICENSE holds the official texts and the terms that the owner chose."""

    text = (go_notices.ROOT / 'LICENSE').read_text(encoding='utf-8')

    def test_the_business_source_license_is_unmodified(self):
        # Covenant 4 allows no change outside the parameters. The digest is that of
        # the words of BUSL-1.1 in the SPDX license list 3.27.0.
        start = self.text.index('Business Source License 1.1\n\nLicense text copyright')
        last = '4. Not to modify this License in any other way.'
        official = words(self.text[start:self.text.index(last) + len(last)])
        self.assertEqual(hashlib.sha256(official.encode()).hexdigest(), '17c024314a81ee56e00897c96c92b864dc50d9622e988882b917a3b9e3051c72')

    def test_the_change_license_is_the_whole_mozilla_public_license(self):
        for client in ('pkg/cratectl', 'integrations/mcp', 'integrations/terraform', 'integrations/conformance'):
            mozilla = (go_notices.ROOT / client / 'LICENSE').read_text(encoding='utf-8')
            self.assertEqual(hashlib.sha256(mozilla.encode()).hexdigest(), '3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04')
            self.assertTrue(self.text.endswith('-' * 76 + '\n\n' + mozilla))

    def test_the_parameters(self):
        parameters = self.text[self.text.index('\nParameters\n'):self.text.index('\nNotice\n')]
        for line in ('Licensor:             certctl LLC', 'Change Date:          Four years from the date the Licensed Work is published.',
                     'Change License:       Mozilla Public License 2.0'):
            self.assertIn('\n' + line + '\n', parameters)
        # The core works without a license key and has no caps (GOAL sections 2 and 3).
        self.assertNotRegex(words(parameters), r'(?i)license[- ]key|circumvent|number of (users|tenants|repositories)')

    def test_each_file_has_the_license_of_its_tree(self):
        work = words(self.text[self.text.index('\nLicensed Work:'):self.text.index('\nAdditional Use Grant:')])
        outside = set(re.findall('`([a-z_]+)/`', work))
        self.assertEqual(outside, {'integrations', 'pkg', 'third_party'})
        self.assertFalse((go_notices.ROOT / 'ee').exists(), 'LICENSE says that no part is proprietary')
        for top in sorted(path for path in go_notices.ROOT.iterdir() if path.is_dir() and not path.name.startswith('.')):
            if top.name in ('third_party', 'evidence', 'bin'):
                continue
            # Two tables hold data from the Unicode Consortium beside our code.
            expected = r'MPL-2\.0' if top.name in outside else r'BUSL-1\.1( AND Unicode-3\.0)?'
            for path in top.rglob('*.go'):
                if 'node_modules' not in path.parts:
                    self.assertRegex(path.read_text(encoding='utf-8'), 'SPDX-License-Identifier: ' + expected + '\n', path)

    def test_the_programs_carry_it(self):
        self.assertEqual((go_notices.ROOT / go_notices.OWN).read_text(encoding='utf-8'), self.text)


if __name__ == '__main__':
    unittest.main()
