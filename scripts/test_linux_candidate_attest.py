# SPDX-License-Identifier: BUSL-1.1
import unittest

import linux_candidate_attest as attest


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


if __name__ == '__main__':
    unittest.main()
