# SPDX-License-Identifier: BUSL-1.1
import os
import pathlib
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree

from maven_mirror import maven_mirror_arguments


class MavenMirrorTest(unittest.TestCase):
    def test_only_central_is_mirrored_and_only_when_named(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(maven_mirror_arguments(directory), [])
                self.assertEqual(os.listdir(directory), [])
            with mock.patch.dict(os.environ, {'CRATECTL_MAVEN_CENTRAL_MIRROR': 'https://mirror.example/maven2/'}):
                flag, path = maven_mirror_arguments(directory)
            mirror = ElementTree.fromstring(pathlib.Path(path).read_text()).find('mirrors/mirror')
            self.assertEqual((flag, mirror.findtext('mirrorOf'), mirror.findtext('url')), ('-gs', 'central', 'https://mirror.example/maven2/'))

    def test_an_unsafe_mirror_is_refused(self):
        for bad in ('http://mirror.example/maven2/', 'https://mirror.example/maven2', 'https://user@mirror.example/', 'https://mirror.example/?a=/', 'https:///'):
            with self.subTest(bad), tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {'CRATECTL_MAVEN_CENTRAL_MIRROR': bad}):
                with self.assertRaises(ValueError):
                    maven_mirror_arguments(directory)


if __name__ == '__main__':
    unittest.main()
