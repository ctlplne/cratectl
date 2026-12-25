#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Qualification artifact selection must stay inside its owned workspace."""
import os
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from qualification_contract import CURRENT_SCHEMA, candidate_artifact_names, candidate_binary_directory, validate_historical_build, dotnet_sdk_pin
from qualification_contract import CONSOLE_FOCUSED_SPECS, CONSOLE_TEST_COUNT, native_database_passwords, reviewed_check_count

ROOT = Path(__file__).resolve().parents[1]


class QualificationLedgers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def read(name):
            return json.loads((ROOT / 'docs/qualification' / (name + '.json')).read_bytes())

        cls.capabilities = read('parity')['capabilities']
        cls.journeys = read('journeys')['journeys']
        cls.remaining = read('remaining')
        cls.review = read('verification-review')

    def test_one_matching_journey_per_capability(self):
        journeys = {row['capability']: row for row in self.journeys}
        self.assertEqual(len(journeys), len(self.journeys))
        self.assertEqual(len({row['id'] for row in self.journeys}), len(journeys))
        self.assertCountEqual([row['id'] for row in self.capabilities], journeys.keys())
        for row in self.capabilities:
            with self.subTest(capability=row['id']):
                journey = journeys[row['id']]
                self.assertEqual(row['acceptance_journey'], journey['id'])
                self.assertEqual(row['state'], journey['state'])
                self.assertEqual(row['candidate'], journey['candidate'])
                self.assertEqual(len(row['evidence']), len(set(row['evidence'])))
                self.assertCountEqual(row['evidence'], journey['evidence'])
        for path in {path for row in self.capabilities for path in row['evidence']}:
            self.assertTrue((ROOT / path).is_file(), path)

    def test_unfinished_inventory_and_verified_candidates(self):
        pending = [row['id'] for row in self.capabilities if row['state'] != 'verified']
        self.assertCountEqual(self.remaining['unfinished_capabilities'], pending)
        if pending:
            self.assertIs(self.remaining['goal_complete'], False)
        decisions = {(row['id'], row['candidate']): row for row in self.review['reviews']}
        campaigns = {}
        for row in self.capabilities:
            if row['state'] != 'verified':
                continue
            with self.subTest(capability=row['id']):
                decision = decisions[row['id'], row['candidate']]
                self.assertEqual(decision['decision'], 'verified')
                self.assertTrue(decision['reasons'])
                self.assertTrue(row['client_versions'])
                self.assertIn('Verified at', row['limits'])
                path = decision.get('campaign', self.review['campaign'])
                self.assertIn(path, row['evidence'])
                if path not in campaigns:
                    campaigns[path] = json.loads((ROOT / path).read_bytes())
                self.assertIs(campaigns[path]['whole_accepted'], True)
                self.assertEqual(campaigns[path]['candidate'], row['candidate'])


class CandidateArtifacts(unittest.TestCase):
    def test_native_manifest_requires_exact_owned_database_and_roles(self):
        suffix = '@127.0.0.1:35432/cratectl?sslmode=disable'
        owner, runtime = 'a_' * 21, 'b-' * 21
        environment = {'CRATECTL_OWNER_DSN': 'postgres://cratectl_owner:' + owner + suffix,
                       'CRATECTL_DSN': 'postgres://cratectl_app:' + runtime + suffix}
        self.assertEqual(native_database_passwords(environment), (owner, runtime))
        for key, value in environment.items():
            for bad in ('', value.replace('127.0.0.1', 'localhost'), value.replace(':35432', ':5432'),
                        value.replace('/cratectl?', '/other?'), value + '&host=other', value + '\n',
                        environment['CRATECTL_DSN' if key == 'CRATECTL_OWNER_DSN' else 'CRATECTL_OWNER_DSN']):
                with self.assertRaises(ValueError):
                    native_database_passwords({**environment, key: bad})

    def test_native_manifest_rejects_ci_reporting(self):
        for flag in ('--ci-architecture', '--npm-search-ci-architecture'):
            result = subprocess.run([sys.executable, ROOT / 'scripts/conformance_repository_manifest.py',
                                     '--native-db', flag, 'arm64'], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b'local fixture only', result.stderr)

    def test_console_selection_matches_the_reviewed_browser_inventory(self):
        specs = {path.name: path.read_text() for path in (ROOT/'web/tests').glob('*.spec.mjs')}
        def count(source):
            return sum(line.startswith('test(') for line in source.splitlines())
        self.assertEqual(sum(map(count, specs.values())), CONSOLE_TEST_COUNT)
        self.assertIn('retention-schedule', CONSOLE_FOCUSED_SPECS)
        for workflow, filename in CONSOLE_FOCUSED_SPECS.items():
            with self.subTest(workflow=workflow):
                self.assertEqual(count(specs[filename]), 1)
                self.assertIn(workflow + '-browser-proof.json', specs[filename])
        result = subprocess.run([sys.executable, ROOT/'scripts/conformance_console.py',
                                 '--workflow', 'retention-schedule', '--help'],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_every_pinned_historical_lifecycle_input_is_admitted_before_resource_setup(self):
        manifest=json.loads((ROOT/'docs/qualification/upgrade-baselines.json').read_text())
        # The real driver parses before loading binaries, credentials or opening
        # a database. --help makes this a local, resource-free CLI contract test.
        for baseline in [row['schema'] for row in manifest['baselines'] if row['schema'] is not None]:
            with self.subTest(baseline=baseline):
                result=subprocess.run([sys.executable,ROOT/'scripts/conformance_lifecycle.py','--baseline-version',str(baseline),'--help'],capture_output=True,timeout=5)
                self.assertEqual(result.returncode,0,result.stderr.decode())
        for baseline in [0,1,CURRENT_SCHEMA,CURRENT_SCHEMA+1]:
            with self.subTest(rejected=baseline):
                result=subprocess.run([sys.executable,ROOT/'scripts/conformance_lifecycle.py','--baseline-version',str(baseline),'--help'],capture_output=True,timeout=5)
                self.assertEqual(result.returncode,2)
                self.assertIn(b'invalid choice',result.stderr)

    def test_dotnet_sdk_selection_requires_an_exact_stable_pin(self):
        with tempfile.TemporaryDirectory(prefix='cratectl-sdk-pin-',dir=ROOT/'.cache') as temporary:
            root=Path(temporary);path=root/'global.json'
            sdk={'version':'10.0.403','rollForward':'disable','allowPrerelease':False}
            path.write_text(json.dumps({'sdk':sdk}));self.assertEqual(dotnet_sdk_pin(root),'10.0.403')
            for change in [{'version':'10.0.x'},{'version':'10.0.403-rc.1'},{'version':'11.0.100'},
                           {'rollForward':'latestPatch'},{'allowPrerelease':True},{'allowPrerelease':0},{'paths':['/foreign/sdk']}]:
                path.write_text(json.dumps({'sdk':{**sdk,**change}}))
                with self.subTest(change=change),self.assertRaises(ValueError):dotnet_sdk_pin(root)
            for document in [None, 1, [], 'sdk', {}, {'sdk':None}, {'sdk':sdk,'other':{}}]:
                path.write_text(json.dumps(document))
                with self.subTest(document=document),self.assertRaises(ValueError):dotnet_sdk_pin(root)
            path.write_text('{')
            with self.assertRaises(ValueError):dotnet_sdk_pin(root)
            path.write_text(' '*4097)
            with self.assertRaises(ValueError):dotnet_sdk_pin(root)

    def test_historical_identity_rejects_wrong_source_dirty_and_cross_built_bytes(self):
        source = '1' * 40
        values = {'vcs': 'git', 'vcs.revision': source, 'vcs.modified': 'false', 'GOOS': 'linux', 'GOARCH': 'amd64'}
        def metadata(settings):
            return '\n'.join('\tbuild\t' + key + '=' + value for key, value in settings.items())
        self.assertEqual(validate_historical_build(metadata(values), source, 'linux', 'amd64'), values)
        for key, value in [('vcs.revision', '2' * 40), ('vcs.modified', 'true'), ('GOOS', 'darwin'), ('GOARCH', 'arm64')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_historical_build(metadata({**values, key: value}), source, 'linux', 'amd64')
        with self.assertRaises(ValueError):
            validate_historical_build('', source, 'linux', 'amd64')

    def test_suites_and_verifier_share_one_reviewed_check_count(self):
        sys.path.append(str(ROOT/'scripts/ci'))
        import campaign_reports
        for name in ('CONSOLE_CHECKS', 'CONFORMANCE_CHECKS', 'SERVICE_CHECKS'):
            self.assertEqual(reviewed_check_count(name), getattr(campaign_reports, name))
        with self.assertRaises(ValueError):
            reviewed_check_count('BROWSER_CHECKS')

    def test_active_default_and_explicit_candidate_precedence(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(candidate_binary_directory(), ROOT / 'bin')
            self.assertEqual(candidate_artifact_names(), ['bin/cratectld', 'bin/cratectl'])
        with patch.dict(os.environ, {'CRATECTL_QUALIFICATION_BIN_DIR': '.cache/candidate-production'}):
            self.assertEqual(candidate_artifact_names(), ['.cache/candidate-production/cratectld', '.cache/candidate-production/cratectl'])
            self.assertEqual(candidate_binary_directory('.cache/candidate-race'), ROOT / '.cache/candidate-race')

    def test_sibling_absolute_and_symlink_escape_are_rejected(self):
        with self.assertRaises(ValueError):
            candidate_binary_directory(ROOT.parent / 'sibling/bin')
        with self.assertRaises(ValueError):
            candidate_binary_directory('../sibling/bin')
        with tempfile.TemporaryDirectory(prefix='cratectl-selector-', dir=ROOT / '.cache') as temporary:
            link = Path(temporary) / 'escaped'
            link.symlink_to('/private/tmp', target_is_directory=True)
            with self.assertRaises(ValueError):
                candidate_binary_directory(link)


if __name__ == '__main__':
    unittest.main()
