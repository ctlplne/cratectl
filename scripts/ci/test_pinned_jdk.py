#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The JDK that CI runs is the pinned one."""
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import pinned_jdk
import sandbox_tools

ROOT = Path(__file__).resolve().parents[2]


def archive(text):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as tar:
        entry = tarfile.TarInfo('jdk-21/bin/java')
        entry.size, entry.mode = len(text), 0o755
        tar.addfile(entry, io.BytesIO(text))
    return out.getvalue()


class PinnedJDK(unittest.TestCase):
    def test_only_the_pinned_bytes_are_installed(self):
        good = archive(b'java')
        pins = {'jdk': ('tree', {'arm64': ('https://example.test/jdk.tar.gz', hashlib.sha256(good).hexdigest())}, None)}
        with patch.object(sandbox_tools, 'PINS', pins), tempfile.TemporaryDirectory() as directory:
            home = pinned_jdk.install('arm64', directory + '/jdk', lambda url, timeout: io.BytesIO(good))
            self.assertEqual(Path(home, 'bin/java').read_bytes(), b'java')
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                pinned_jdk.install('arm64', directory + '/other', lambda url, timeout: io.BytesIO(archive(b'jaba')))
            self.assertFalse(Path(directory, 'other').exists())

    def test_every_runner_architecture_has_a_pin(self):
        self.assertEqual(set(pinned_jdk.ARCHITECTURES.values()), set(sandbox_tools.PINS['jdk'][1]))

    def test_no_workflow_takes_an_unpinned_jdk(self):
        for path in (ROOT / '.github/workflows').glob('*.yml'):
            self.assertNotIn('setup-java', path.read_text(), path.name)


if __name__ == '__main__':
    unittest.main()
