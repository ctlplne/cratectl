# SPDX-License-Identifier: BUSL-1.1
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import linux_candidate_attest as attest

# Stand-ins for the pinned tools. Each refuses a file argument that does not
# exist from its own working directory, which is how a relative path fails.
STUBS = {
    'syft': """#!/bin/sh
case "$1" in
version) printf 'Application: syft\nVersion: 1.57.2\n' ;;
scan) test -d "${2#dir:}" || exit 2; printf '{"components":[{"name":"stdlib","version":"go1.27.5","purl":"pkg:golang/stdlib@go1.27.5"}]}' > "${4#cyclonedx-json=}" ;;
esac
""",
    'osv-scanner': """#!/bin/sh
if test "$1" = --version; then echo 'osv-scanner version: 2.7.1'; exit 0; fi
for last; do :; done
test -f "$last" || exit 2
case "$last" in *control*) echo '{"results":[{"packages":[{"package":{"name":"stdlib","version":"1.20.0"},"groups":[{"ids":["GO-1"]}]}]}]}'; exit 1 ;; esac
echo '{"results":[]}'
""",
    'cosign': """#!/bin/sh
for last; do :; done
case "$1" in
version) echo 'GitVersion:    v3.1.6' ;;
generate-key-pair) echo key > cosign.key; echo pub > cosign.pub ;;
attest-blob) bundle=; previous=; for arg; do test "$previous" = --bundle && bundle=$arg; previous=$arg; done
  test -f "$last" || { echo "open $last: no such file or directory" >&2; exit 1; }; echo bundle > "$bundle" ;;
verify-blob-attestation) test -f "$last" || exit 1; case "$last" in *.tampered) exit 1 ;; esac ;;
esac
""",
}


class AttestTest(unittest.TestCase):
    def test_stdlib_version_is_normalized_for_osv(self):
        document = {'components': [{'name': 'stdlib', 'version': 'go1.27.5', 'purl': 'pkg:golang/stdlib@go1.27.5'},
                                   {'name': 'golang.org/x/net', 'version': 'v0.64.0', 'purl': 'pkg:golang/golang.org/x/net@v0.64.0'}]}
        self.assertTrue(attest.normalize_stdlib(document))
        self.assertEqual(document['components'][0], {'name': 'stdlib', 'version': '1.27.5', 'purl': 'pkg:golang/stdlib@1.27.5'})
        self.assertEqual(document['components'][1]['version'], 'v0.64.0')
        self.assertFalse(attest.normalize_stdlib(document))

    def test_findings_keep_every_group(self):
        scanned = {'results': [{'packages': [{'package': {'name': 'stdlib', 'version': '1.20.0'},
                                              'groups': [{'ids': ['GO-1', 'CVE-1'], 'aliases': ['CVE-1'], 'max_severity': '7.5'}, {'ids': ['GO-2']}]}]}]}
        found = attest.findings_of(scanned)
        self.assertEqual([f['id'] for f in found], ['GO-1', 'GO-2'])
        self.assertEqual(found[0]['max_severity'], '7.5')
        self.assertEqual(attest.findings_of({}), [])


    def test_a_relative_candidate_directory_is_attested(self):
        folder = Path(tempfile.mkdtemp(prefix='cratectl-attest-test-'))
        self.addCleanup(lambda: __import__('shutil').rmtree(folder))
        tools = folder / 'tools'
        tools.mkdir()
        for name, body in STUBS.items():
            (tools / name).write_text(body)
            (tools / name).chmod(stat.S_IRWXU)
        candidates = folder / 'candidates' / 'abc'
        candidates.mkdir(parents=True)
        with tarfile.open(candidates / 'cratectl-linux-amd64.tar.gz', 'w:gz') as tar:
            data = b'cratectl'
            info = tarfile.TarInfo('cratectl/bin/cratectl')
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        with zipfile.ZipFile(tools / 'all.zip', 'w') as database:
            database.writestr('GO-1.json', '{}')
        previous = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, previous)
        # As in CI: absolute tools and a candidate directory relative to the
        # repository root.
        argv = ['attest', '--candidate-dir', 'candidates/abc', '--candidate', 'abc', '--syft', str(tools / 'syft'), '--osv-scanner', str(tools / 'osv-scanner'),
                '--osv-go-db', 'tools/all.zip', '--cosign', str(tools / 'cosign'), '--output', 'report.json']
        with mock.patch.object(sys, 'argv', argv), mock.patch('sys.stdout', new_callable=io.StringIO):
            attest.main()
        report = json.loads((folder / 'report.json').read_text())
        self.assertEqual(report['positive_control_findings'], 1)
        self.assertEqual([(a['archive'], a['provenance_verified'], a['tampered_archive_refused'], a['findings']) for a in report['archives']],
                         [('cratectl-linux-amd64.tar.gz', True, True, [])])


if __name__ == '__main__':
    unittest.main()
