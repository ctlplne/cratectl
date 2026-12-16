# SPDX-License-Identifier: BUSL-1.1
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location('image_scan', pathlib.Path(__file__).with_name('image_scan.py'))
image_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(image_scan)


class SummarizeTest(unittest.TestCase):
    def test_counts_own_findings_and_analyzed_targets(self):
        report = {'Results': [
            {'Target': 'usr/local/bin/cratectld', 'Type': 'gobinary', 'Packages': [{}, {}, {}],
             'Vulnerabilities': [{'VulnerabilityID': 'CVE-1', 'PkgName': 'stdlib', 'InstalledVersion': 'v1.0', 'FixedVersion': 'v1.1', 'Severity': 'HIGH'}]},
            {'Target': 'etc/os-release', 'Type': 'alpine', 'Vulnerabilities': [{'VulnerabilityID': 'CVE-2', 'Severity': 'LOW'}]},
        ]}
        counts, own, targets = image_scan.summarize(report)
        self.assertEqual(counts, {'HIGH': 1, 'LOW': 1})
        self.assertEqual(own[0]['id'], 'CVE-1')
        self.assertEqual(targets, {'usr/local/bin/cratectld': {'type': 'gobinary', 'packages': 3}})

    def test_secrets_count(self):
        counts, own, _ = image_scan.summarize({'Results': [{'Target': 'usr/local/bin/cratectl', 'Secrets': [{'RuleID': 'github-pat', 'Severity': 'CRITICAL'}]}]})
        self.assertEqual(counts, {'SECRET': 1})
        self.assertEqual(own[0]['type'], 'secret')

    def test_empty_report_analyzes_nothing(self):
        self.assertEqual(image_scan.summarize({}), ({}, [], {}))


if __name__ == '__main__':
    unittest.main()
