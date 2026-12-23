# SPDX-License-Identifier: BUSL-1.1
"""Tests for the scanner sandbox's pinned analyzer fetch."""
import hashlib
import io
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sandbox_tools  # noqa: E402


def tar_bytes(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as archive:
        for name, body, kind, link in members:
            info = tarfile.TarInfo(name)
            if kind == 'dir':
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
            elif kind == 'link':
                info.type, info.linkname = tarfile.SYMTYPE, link
                archive.addfile(info)
            else:
                info.size, info.mode = len(body), 0o755
                archive.addfile(info, io.BytesIO(body))
    return buf.getvalue()


class Opener:
    def __init__(self, data):
        self.data = data

    def __call__(self, url, timeout):
        return io.BytesIO(self.data[url])


class SandboxToolsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_fetch_requires_the_pinned_digest_and_https(self):
        data = b'analyzer'
        good = hashlib.sha256(data).hexdigest()
        opener = Opener({'https://example.test/a': data, 'http://example.test/a': data})
        self.assertEqual(sandbox_tools.fetch('https://example.test/a', good, opener), data)
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            sandbox_tools.fetch('https://example.test/a', '0' * 64, opener)
        with self.assertRaisesRegex(ValueError, 'HTTPS'):
            sandbox_tools.fetch('http://example.test/a', good, opener)

    def test_a_refused_download_is_tried_again_and_at_the_mirror_of_central(self):
        data = b'analyzer'
        good = hashlib.sha256(data).hexdigest()
        asked = []

        def answers(*codes):
            replies = iter(codes)

            def opener(url, timeout):
                asked.append(url)
                code = next(replies)
                if code != 200:
                    raise urllib.error.HTTPError(url, code, 'refused', {}, None)
                return io.BytesIO(data)
            return opener

        central, mirror = sandbox_tools.CENTRAL + 'a.jar', sandbox_tools.CENTRAL_MIRROR + 'a.jar'
        for url, codes, want in ((central, (429, 200), [central, mirror]), (central, (429, 503, 200), [central, mirror, central]),
                                 ('https://example.test/a', (500, 200), ['https://example.test/a'] * 2)):
            with self.subTest(url=url, codes=codes), mock.patch.object(sandbox_tools.time, 'sleep'):
                asked.clear()
                self.assertEqual(sandbox_tools.fetch(url, good, answers(*codes)), data)
                self.assertEqual(asked, want)
        # A wrong digest and a definite refusal end it at once.
        with mock.patch.object(sandbox_tools.time, 'sleep'):
            for digest, codes, error in (('0' * 64, (200,), ValueError), (good, (404,), urllib.error.HTTPError)):
                asked.clear()
                with self.assertRaises(error):
                    sandbox_tools.fetch(central, digest, answers(*codes))
                self.assertEqual(asked, [central])
            asked.clear()
            with self.assertRaises(urllib.error.HTTPError):
                sandbox_tools.fetch(central, good, answers(*[429] * 6))
            self.assertEqual(asked, [central, mirror] * 3)

    def test_binary_members_are_extracted_as_executables(self):
        archive = tar_bytes([('node-v1/bin/node', b'#!node', 'file', None), ('node-v1/README', b'x', 'file', None)])
        target = os.path.join(self.dir, 'node')
        sandbox_tools.unpack_binary(archive, 'bin/node', target)
        self.assertEqual(open(target, 'rb').read(), b'#!node')
        self.assertTrue(os.stat(target).st_mode & stat.S_IXUSR)
        with self.assertRaisesRegex(ValueError, 'missing'):
            sandbox_tools.unpack_binary(archive, 'bin/npm', os.path.join(self.dir, 'npm'))

    def test_trees_drop_their_top_directory_and_keep_inner_links(self):
        archive = tar_bytes([('go/', b'', 'dir', None), ('go/bin/go', b'go', 'file', None),
                             ('go/pkg/tool', b'', 'link', '../bin')])
        dest = os.path.join(self.dir, 'go')
        sandbox_tools.unpack_tree(archive, dest)
        self.assertEqual(open(os.path.join(dest, 'bin', 'go'), 'rb').read(), b'go')
        self.assertEqual(os.readlink(os.path.join(dest, 'pkg', 'tool')), '../bin')

    def test_trees_refuse_escaping_members_and_links(self):
        for members in ([('jdk/', b'', 'dir', None), ('jdk/../../evil', b'x', 'file', None)],
                        [('jdk/', b'', 'dir', None), ('jdk/lib/x', b'', 'link', '../../../etc/passwd')],
                        [('jdk/', b'', 'dir', None), ('jdk/lib/y', b'', 'link', '/etc/passwd')],
                        [('a/x', b'', 'file', None), ('b/y', b'', 'file', None)]):
            dest = tempfile.mkdtemp(dir=self.dir)
            os.rmdir(dest)
            with self.assertRaises(ValueError):
                sandbox_tools.unpack_tree(tar_bytes(members), dest)

    def test_zip_trees_drop_their_top_directory(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr('spotbugs-4/lib/spotbugs.jar', b'jar')
        dest = os.path.join(self.dir, 'spotbugs')
        sandbox_tools.unpack_tree(buf.getvalue(), dest, zipped=True)
        self.assertEqual(open(os.path.join(dest, 'lib', 'spotbugs.jar'), 'rb').read(), b'jar')

    def test_every_pin_names_both_architectures_over_https(self):
        for name, (layout, sources, member) in sandbox_tools.PINS.items():
            self.assertEqual(set(sources), {'amd64', 'arm64'}, name)
            for url, sha256 in sources.values():
                self.assertTrue(url.startswith('https://'), name)
                self.assertRegex(sha256, '^[0-9a-f]{64}$')
            self.assertEqual(layout == 'tar-binary', member is not None, name)

    def test_install_lays_out_the_tools_the_sandbox_test_reads(self):
        data, pins = {}, {}
        for name, (layout, sources, member) in sandbox_tools.PINS.items():
            if layout == 'binary' or layout == 'file':
                body = name.encode()
            elif layout == 'tar-binary':
                body = tar_bytes([('top/' + member, name.encode(), 'file', None)])
            elif layout == 'tree':
                body = tar_bytes([('top/', b'', 'dir', None), ('top/bin/' + name, b'x', 'file', None)])
            else:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, 'w') as archive:
                    archive.writestr('top/lib/' + name + '.jar', b'x')
                body = buf.getvalue()
            url = 'https://example.test/' + name
            data[url] = body
            pins[name] = (layout, {arch: (url, hashlib.sha256(body).hexdigest()) for arch in ('amd64', 'arm64')}, member)
        original = sandbox_tools.PINS
        sandbox_tools.PINS = pins
        try:
            dest = os.path.join(self.dir, 'tools')
            sandbox_tools.install('arm64', dest, Opener(data))
        finally:
            sandbox_tools.PINS = original
        for name in ('syft', 'osv-scanner', 'gitleaks', 'gosec', 'node'):
            self.assertTrue(os.access(os.path.join(dest, name), os.X_OK), name)
        self.assertTrue(os.path.isfile(os.path.join(dest, 'jdk', 'bin', 'jdk')))
        self.assertTrue(os.path.isfile(os.path.join(dest, 'go', 'bin', 'go')))
        self.assertTrue(os.path.isfile(os.path.join(dest, 'spotbugs', 'lib', 'spotbugs.jar')))
        self.assertEqual(open(os.path.join(dest, 'findsecbugs.jar'), 'rb').read(), b'findsecbugs.jar')
        with self.assertRaisesRegex(ValueError, 'architecture'):
            sandbox_tools.install('riscv64', dest, Opener(data))


if __name__ == '__main__':
    unittest.main()
