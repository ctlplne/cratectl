#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Owned API/run stand-ins; retained reports never execute artifact code."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import accept_campaign as acceptance
from test_go_export_portability_evidence import complete as complete_legacy_contract
from test_go_common_export_portability_evidence import complete as complete_common_contract
from test_go_requirement_export_portability_evidence import complete as complete_requirement_contract
from campaign_contract import (COMPATIBLE_FILES, INTEGRATION_PACKAGES, INTEGRATION_PARTS, MACOS_JOURNEYS, OPTIONAL_CONTRACTS, VALIDATOR_FILES,
                               WORKFLOWS, integration_part, integration_tests, jobs)
from campaign_reports import CONSOLE_CHECKS, NATIVE_COUNTS, SECRET_RULE_CASES, SERVICE_CHECKS
from campaign_transport import EvidenceError, REPOSITORY
from test_windows_cli_evidence import complete as complete_windows

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = 'a' * 40


class Source:
    candidate = CANDIDATE
    verifier = 'b' * 40
    paths = set()
    compatibility = []
    inventory = {'integration_functions': 274, 'named_go_functions': 96, 'fuzz_targets': 57}
    baselines = json.loads((ROOT / 'scripts/ci/testdata/schema16-historical-baselines.json').read_text())['baselines']

    def __call__(self, _):
        return b'owned-fixture'


class HistoricalBaselineAdmission(unittest.TestCase):
    def test_the_current_schema_is_reviewed_everywhere(self):
        # Schema 23 had its baseline and jobs, but the candidate check still
        # ended at 22, and only the first campaign to get that far showed it.
        current = int(re.findall(r'^CURRENT_SCHEMA = (\d+)$', (ROOT / 'scripts/qualification_contract.py').read_text(), re.M)[0])
        self.assertEqual(acceptance.REVIEWED_SCHEMAS[-1], current)
        baselines = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_text())['baselines']
        acceptance.validate_baselines(baselines, current)
        self.assertTrue(jobs('main', current) and jobs('upgrades', current))
        self.assertEqual((ROOT / 'scripts/ci/accept_campaign.py').read_text().count('17, 18, 19'), 1)

    def test_only_exact_frozen_summary_baseline_bound_change_is_compatible(self):
        name = 'scripts/ci/evidence_summary.py'
        old = (ROOT / 'scripts/ci/testdata/schema17-evidence-summary.py.txt').read_bytes()
        current = (ROOT / 'scripts/ci/testdata/schema18-before-requirement-evidence-summary.py.txt').read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(), acceptance.SCHEMA17_SUMMARY_SHA256)
        entry = acceptance.compatible_contract(name, old, current, 17)
        self.assertEqual(entry['sha256'], hashlib.sha256(old).hexdigest())
        self.assertEqual(entry['verifier_sha256'], hashlib.sha256(current).hexdigest())
        for original, verifier, schema in [(old, current, 18), (old + b'\n', current, 17),
                (old, current + b'\n', 17), (old, current.replace(b'*range(2, 18)', b'*range(2, 19)'), 17),
                (old, current.replace(b"len(report['baselines']) > 17", b"len(report['baselines']) > 18"), 17),
                (old, current.replace(b"'binary_sha256'", b"'unreviewed_field'"), 17)]:
            with self.subTest(schema=schema), self.assertRaises(EvidenceError):
                acceptance.compatible_contract(name, original, verifier, schema)
        # New requirement-report extraction is a different contract. The exact
        # old exception cannot be widened to accept it for historical sources.
        with self.assertRaises(EvidenceError):
            acceptance.compatible_contract(name, old, (ROOT / name).read_bytes(), 17)

    def test_only_exact_frozen_upgrade_workflow_has_cross_generation_compatibility(self):
        name = '.github/workflows/upgrade-qualification.yml'
        old = (ROOT / 'scripts/ci/testdata/schema17-upgrade-workflow.yml').read_bytes()
        current = (ROOT / name).read_bytes()
        self.assertEqual(hashlib.sha256(old).hexdigest(), acceptance.SCHEMA17_UPGRADE_WORKFLOW_SHA256)
        entry = acceptance.compatible_contract(name, old, current, 17)
        self.assertEqual(entry['sha256'], hashlib.sha256(old).hexdigest())
        self.assertEqual(entry['verifier_sha256'], hashlib.sha256(current).hexdigest())
        self.assertNotIn('compatibility', acceptance.compatible_contract(name, current, current, 18))
        self.assertIn('every schema 2–16 upgrade', jobs('upgrades', 17)['Real PostgreSQL controlled upgrades (amd64)']['required'][2])
        self.assertIn('every schema 2–17 upgrade', jobs('upgrades', 18)['Real PostgreSQL controlled upgrades (amd64)']['required'][2])
        self.assertIn('every schema 2–19 upgrade', jobs('upgrades', 20)['Real PostgreSQL controlled upgrades (amd64)']['required'][2])
        self.assertIn('every schema 2–20 upgrade', jobs('upgrades', 21)['Real PostgreSQL controlled upgrades (amd64)']['required'][2])
        self.assertIn('every schema 2–21 upgrade', jobs('upgrades', 22)['Real PostgreSQL controlled upgrades (amd64)']['required'][2])
        self.assertIn('every schema 2–22 upgrade', jobs('upgrades', 23)['Real PostgreSQL controlled upgrades (amd64)']['required'][2])
        for original, verifier, path, schema in [
                (old, current, name, 18), (old, current, '.github/workflows/ci.yml', 17),
                (old + b'\n', current, name, 17), (old, current + b'\n', name, 17),
                (old, current.replace(b'14 15 16 17 18 19 20 21 22; do', b'14 15 17 18 19 20 21 22; do'), name, 17),
                (old, current.replace(b'ubuntu-24.04', b'ubuntu-latest'), name, 17)]:
            with self.subTest(path=path, schema=schema), self.assertRaises(EvidenceError):
                acceptance.compatible_contract(path, original, verifier, schema)

    def test_active_ci_database_services_share_the_exact_patched_image(self):
        pin = b'image: ' + acceptance.PATCHED_POSTGRES
        candidate = (ROOT / 'scripts/compose_evaluation.py').read_bytes()
        self.assertIn(acceptance.PATCHED_POSTGRES, candidate)
        for filename in ('ci.yml', 'go-modules.yml', 'go-export-portability.yml', 'upgrade-qualification.yml',
                         'jvm-clients.yml', 'oci-clients.yml', 'browser-repair.yml'):
            workflow = (ROOT / '.github/workflows' / filename).read_bytes()
            self.assertEqual(workflow.count(pin), 3 if filename == 'jvm-clients.yml' else 1, filename)
            self.assertNotIn(b'image: postgres:16.15-alpine', workflow)

    def test_schema18_requires_qualified17_and_every_previous_binary(self):
        current = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_bytes())['baselines'][:-5]
        acceptance.validate_baselines(current, 18)
        acceptance.validate_baselines(current[:-1], 17)
        for change in ('missing17', 'wrong17source', 'wrong17path', 'missingold', 'duplicate', 'reordered', 'unreviewedtarget'):
            rows = copy.deepcopy(current)
            schema = 18
            if change == 'missing17': rows.pop()
            elif change == 'wrong17source': rows[-1]['source'] = 'f' * 40
            elif change == 'wrong17path': rows[-1]['binary'] = '.cache/unqualified/cratectld'
            elif change == 'missingold': rows.pop(3)
            elif change == 'duplicate': rows[2] = copy.deepcopy(rows[1])
            elif change == 'reordered': rows[2], rows[3] = rows[3], rows[2]
            elif change == 'unreviewedtarget': schema = 19
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                acceptance.validate_baselines(rows, schema)

    def test_schema19_requires_exact_qualified_schema18_source_and_binary(self):
        current = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_bytes())['baselines'][:-4]
        acceptance.validate_baselines(current, 19)
        with self.assertRaises(EvidenceError):
            acceptance.validate_baselines(current[:-1], 19)
        changed = copy.deepcopy(current)
        changed[-1]['source'] = current[-2]['source']
        with self.assertRaisesRegex(EvidenceError, 'unqualified_schema18_baseline'):
            acceptance.validate_baselines(changed, 19)

    def test_schema20_requires_exact_qualified_schema19_source_and_binary(self):
        current = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_bytes())['baselines'][:-3]
        acceptance.validate_baselines(current, 20)
        with self.assertRaises(EvidenceError):
            acceptance.validate_baselines(current[:-1], 20)
        for field, value, code in (('source', current[-2]['source'], 'unqualified_schema19_baseline'),
                                   ('binary', '.cache/unqualified/cratectld', 'unqualified_schema19_baseline')):
            changed = copy.deepcopy(current)
            changed[-1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, code):
                acceptance.validate_baselines(changed, 20)
        changed = copy.deepcopy(current)
        changed[17]['source'] = 'f' * 40
        with self.assertRaisesRegex(EvidenceError, 'unqualified_schema18_baseline'):
            acceptance.validate_baselines(changed, 20)

    def test_schema21_requires_exact_qualified_schema20_source_and_binary(self):
        current = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_bytes())['baselines'][:-2]
        acceptance.validate_baselines(current, 21)
        with self.assertRaises(EvidenceError):
            acceptance.validate_baselines(current[:-1], 21)
        for field, value, code in (('source', current[-2]['source'], 'unqualified_schema20_baseline'),
                                   ('binary', '.cache/unqualified/cratectld', 'unqualified_schema20_baseline')):
            changed = copy.deepcopy(current)
            changed[-1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, code):
                acceptance.validate_baselines(changed, 21)
        changed = copy.deepcopy(current)
        changed[18]['source'] = 'f' * 40
        with self.assertRaisesRegex(EvidenceError, 'unqualified_schema19_baseline'):
            acceptance.validate_baselines(changed, 21)

    def test_schema22_requires_exact_qualified_schema21_source_and_binary(self):
        current = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_bytes())['baselines'][:-1]
        acceptance.validate_baselines(current, 22)
        with self.assertRaises(EvidenceError):
            acceptance.validate_baselines(current[:-1], 22)
        for field, value, code in (('source', current[-2]['source'], 'unqualified_schema21_baseline'),
                                   ('binary', '.cache/unqualified/cratectld', 'unqualified_schema21_baseline')):
            changed = copy.deepcopy(current)
            changed[-1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, code):
                acceptance.validate_baselines(changed, 22)
        changed = copy.deepcopy(current)
        changed[19]['source'] = 'f' * 40
        with self.assertRaisesRegex(EvidenceError, 'unqualified_schema20_baseline'):
            acceptance.validate_baselines(changed, 22)

    def test_schema23_requires_exact_qualified_schema22_source_and_binary(self):
        current = json.loads((ROOT / 'docs/qualification/upgrade-baselines.json').read_bytes())['baselines']
        acceptance.validate_baselines(current, 23)
        with self.assertRaises(EvidenceError):
            acceptance.validate_baselines(current[:-1], 23)
        for field, value, code in (('source', current[-2]['source'], 'unqualified_schema22_baseline'),
                                   ('binary', '.cache/unqualified/cratectld', 'unqualified_schema22_baseline')):
            changed = copy.deepcopy(current)
            changed[-1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, code):
                acceptance.validate_baselines(changed, 23)
        changed = copy.deepcopy(current)
        changed[20]['source'] = 'f' * 40
        with self.assertRaisesRegex(EvidenceError, 'unqualified_schema21_baseline'):
            acceptance.validate_baselines(changed, 23)


def run(identifier=11, path='ci.yml'):
    return {'id': identifier, 'head_sha': CANDIDATE, 'head_branch': 'main', 'event': 'push',
            'path': '.github/workflows/' + path, 'run_attempt': 1, 'status': 'completed', 'conclusion': 'success',
            'repository': {'full_name': REPOSITORY}, 'head_repository': {'full_name': REPOSITORY}}


class API:
    def __init__(self):
        self.runs = [run()]
        self.snapshots = 0
        self.change_snapshot = False
        self.jobs = []
        self.artifacts = []
        self.bodies = {}
        self.transfers = []
        for n, (name, spec) in enumerate((n, s) for n, s in jobs('main').items() if s['kind'] in ('selection', 'security')):
            self.jobs.append({'id': 101 + n, 'name': name, 'run_id': 11, 'head_sha': CANDIDATE, 'head_branch': 'main',
                              'status': 'completed', 'conclusion': 'success', 'labels': ['ubuntu-24.04'],
                              'steps': [{'name': s, 'status': 'completed', 'conclusion': 'success'} for s in spec['required']]})
            self.bodies['jobs/' + str(101 + n) + '/logs'] = b'owned-private-synthetic-log-context\n'
        for n, name in enumerate(['source', 'fuzz', 'native']):
            self.jobs.append({'id': 201 + n, 'name': name, 'run_id': 11, 'head_sha': CANDIDATE, 'head_branch': 'main',
                              'status': 'completed', 'conclusion': 'skipped', 'steps': []})
        self.add_artifact(301, 'ci-selection', 'ci-selection.json', {'schema': 1, 'candidate': CANDIDATE, 'runtime': False})
        self.security = {'candidate': CANDIDATE, 'run_id': '11', 'runner_os': 'Linux', 'runner_arch': 'X64',
                         'generated_at': 'owned-private-synthetic', 'limits': ['owned-private-synthetic'],
                         'records': [{'report': 'gitleaks-rule-fixtures.json', 'raw_report_sha256': 'c' * 64,
                                      'status': 'passed', 'checks': None, 'cases': SECRET_RULE_CASES, 'source_dirty': None,
                                      'build_source_matches_candidate': None}]}
        self.add_artifact(302, 'ci-summary-security', 'ci-evidence-summary.json', self.security)

    def add_artifact(self, identifier, name, member, report):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(member, json.dumps(report).encode())
        raw = buffer.getvalue()
        self.artifacts = [a for a in self.artifacts if a['id'] != identifier]
        self.artifacts.append({'id': identifier, 'name': name, 'size_in_bytes': len(raw), 'expired': False,
                               'workflow_run': {'id': 11, 'head_sha': CANDIDATE}, 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest()})
        self.bodies['artifacts/' + str(identifier) + '/zip'] = raw

    def listing(self, route, key):
        if route.startswith('runs?'):
            self.snapshots += 1
            values = self.runs + ([run(12, 'go-modules.yml')] if self.change_snapshot and self.snapshots > 1 else [])
        elif key == 'jobs':
            values = self.jobs
        else:
            values = self.artifacts
        return copy.deepcopy(values)

    def get(self, route, **_):
        self.transfers.append(route)
        return self.bodies[route]


class CampaignAcceptance(unittest.TestCase):
    def test_native_windows_jobs_require_both_platforms_exact_steps_and_closed_safe_members(self):
        class WindowsAPI(API):
            def __init__(self, mode):
                super().__init__()
                self.runs.append(run(12, 'windows-cli.yml'))
                self.native_jobs, self.native_artifacts = [], []
                for n, (name, spec) in enumerate(jobs('windows').items()):
                    job = {'id': 400+n, 'name': name, 'run_id': 12, 'head_sha': CANDIDATE, 'head_branch': 'main',
                           'status': 'completed', 'conclusion': 'success', 'labels': [spec['platform'][0]],
                           'steps': [{'name': s, 'status': 'completed', 'conclusion': 'success'} for s in spec['required']]}
                    if n == 0 and mode == 'skipped-step':
                        job['steps'][-1]['conclusion'] = 'skipped'
                    if n == 0 and mode == 'wrong-platform':
                        job['labels'] = ['ubuntu-24.04']
                    report = complete_windows(arch=spec['platform'][2])
                    if n == 0 and mode == 'wrong-helper':
                        report['source_sha256']['scripts/ci/windowscli/process_windows.go'] = '0' * 64
                    if n == 0 and mode == 'private-field':
                        report['owner_sid'] = 'owned-private-synthetic'
                    if n == 0 and mode == 'missing-test':
                        report['tests']['configuration'].pop()
                    member = 'ci-evidence-summary.json' if mode == 'wrong-member' else 'ci-windows-cli-summary.json'
                    self.add_artifact(500+n, spec['artifact'], member, report)
                    artifact = self.artifacts.pop()
                    artifact['workflow_run']['id'] = 12
                    self.native_artifacts.append(artifact)
                    self.native_jobs.append(job)
                    self.bodies['jobs/' + str(400+n) + '/logs'] = b'Native Windows private configuration and owned-job controls passed (15 functions,5 managed commands)\n'
                    if mode == 'missing-marker':
                        self.bodies['jobs/' + str(400+n) + '/logs'] = b'No native observation\n'
                if mode == 'missing-platform':
                    self.native_jobs.pop()

            def listing(self, route, key):
                if route.startswith('runs/12/'):
                    return copy.deepcopy(self.native_jobs if key == 'jobs' else self.native_artifacts)
                return super().listing(route, key)

        result = acceptance.accept(WindowsAPI('valid'), Source(), [11, 12])
        self.assertEqual(len(result['jobs']), 4)
        self.assertEqual([j['report_counts'] for j in result['jobs'] if j['family'] == 'windows'],
                         [{'checks': 15, 'records': 1}] * 2)
        self.assertNotIn('owned-private-synthetic', json.dumps(result))
        for mode in ['skipped-step', 'wrong-platform', 'wrong-helper', 'private-field', 'missing-test', 'wrong-member', 'missing-platform', 'missing-marker']:
            with self.subTest(mode=mode), self.assertRaises(EvidenceError):
                acceptance.accept(WindowsAPI(mode), Source(), [11, 12])

    def pairs(self):
        pairs, runners = {}, {}
        for factory in [complete_legacy_contract, complete_common_contract, complete_requirement_contract]:
            producer, consumer = factory('producer'), factory('consumer')
            key = (producer['profile'], 123)
            pairs[key] = {'producer': producer, 'consumer': consumer}
            runners[key] = {'producer': 100, 'consumer': 200}
        return pairs, runners

    def test_original_and_common_pair_each_bind_distinct_actual_runner_identities(self):
        pairs, runners = self.pairs()
        acceptance.validate_portable_pairs(pairs, runners)
        # Each CPU has its own native SDK bytes; equality across architectures
        # would misrepresent the actual independent native builds.
        for pair in pairs.values():
            pair['consumer']['go_binary_sha256'] = 'e' * 64
        acceptance.validate_portable_pairs(pairs, runners)

    def test_common_pair_missing_peer_changed_inputs_or_code_cannot_pass(self):
        for mode in ['missing', 'files', 'helper', 'run', 'scope']:
            pairs, runners = self.pairs()
            key = ('hosted-common-export-cross-runner-v1', 123)
            value = pairs[key]
            if mode == 'missing':
                del value['consumer']
            if mode == 'files':
                value['consumer']['files_sha256']['root.007.zip'] = 'f' * 64
            if mode == 'helper':
                value['consumer']['process_helper_sha256'] = 'f' * 64
            if mode == 'run':
                value['consumer']['source_run_id'] = '124'
            if mode == 'scope':
                value['consumer']['automatic_closure'] = True
            with self.subTest(mode=mode), self.assertRaises(EvidenceError):
                acceptance.validate_portable_pairs(pairs, runners)

    def test_requirement_pair_binds_all_inputs_helpers_scope_and_actual_runner_id(self):
        for field in ['fixture_sha256', 'public_key_sha256', 'reader_source_sha256', 'probe_helper_sha256',
                      'capsule_source_sha256', 'graph_fixture_source_sha256', 'native_helper_sha256',
                      'process_helper_sha256', 'decoder_sha256', 'script_sha256', 'examined_sources',
                      'selected_roots', 'automatic_closure', 'checksum_authority', 'destination_admission', 'runner']:
            pairs, runners = self.pairs()
            key = ('hosted-requirement-export-cross-runner-v1', 123)
            consumer = pairs[key]['consumer']
            if field == 'runner':
                runners[key]['consumer'] = runners[key]['producer']
            elif type(consumer[field]) is bool:
                consumer[field] = not consumer[field]
            elif type(consumer[field]) is int:
                consumer[field] += 1
            else:
                consumer[field] = 'e' * 64
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                acceptance.validate_portable_pairs(pairs, runners)

    def test_requirement_source_presence_adds_mandatory_workflow_steps_only_to_schema18(self):
        old = jobs('portable', 18)
        current = jobs('portable', 18, requirement_portability=True)
        for name in current:
            self.assertEqual(len(current[name]['required']), len(old[name]['required']) + 2)
            for step in current[name]['required'][-2:]:
                self.assertIn(step, (ROOT / '.github/workflows/go-export-portability.yml').read_text())
        for schema, flag in [(17, True), (18, 'true')]:
            with self.subTest(schema=schema, flag=flag), self.assertRaises(ValueError):
                jobs('portable', schema, requirement_portability=flag)

    def test_false_success_requirement_producer_refuses_missing_transfer_or_skipped_execution_before_logs(self):
        source = Source()
        source.schema = 18
        source.paths = {'scripts/conformance_go_common_export_portable.py', 'scripts/conformance_go_requirement_export_portable.py'}

        class RequirementAPI(API):
            def __init__(self, mode):
                super().__init__()
                self.runs.append(run(12, 'go-export-portability.yml'))
                self.portable_jobs = []
                for n, (name, spec) in enumerate(jobs('portable', 18, requirement_portability=True).items()):
                    steps = [{'name': step, 'status': 'completed', 'conclusion': 'success'} for step in spec['required']]
                    if n == 0 and mode.startswith('missing-step'):
                        del steps[-1 if mode.endswith('1') else -2]
                    if n == 0 and mode == 'skipped-step':
                        steps[-2]['conclusion'] = 'skipped'
                    self.portable_jobs.append({'id': 400+n, 'name': name, 'run_id': 12, 'head_sha': CANDIDATE,
                                               'head_branch': 'main', 'status': 'completed', 'conclusion': 'success',
                                               'labels': [spec['platform'][0]], 'steps': steps})
                self.portable_artifacts = [
                    {'id': 500+n, 'name': name, 'size_in_bytes': 100, 'expired': False,
                     'workflow_run': {'id': 12, 'head_sha': CANDIDATE}, 'digest': 'sha256:'+'c'*64}
                    for n, name in enumerate(['cratectl-owned-go-export-fixture', 'cratectl-owned-go-common-export-fixture',
                                              'cratectl-owned-go-requirement-export-fixture'])]
                if mode == 'missing-transfer':
                    self.portable_artifacts.pop()

            def listing(self, route, key):
                if route.startswith('runs/12/'):
                    return copy.deepcopy(self.portable_jobs if key == 'jobs' else self.portable_artifacts)
                return super().listing(route, key)

        for mode in ['missing-transfer', 'missing-step0', 'missing-step1', 'skipped-step']:
            api = RequirementAPI(mode)
            category = 'artifact_identity' if mode == 'missing-transfer' else 'required_step_not_passed'
            with self.subTest(mode=mode), self.assertRaisesRegex(EvidenceError, category):
                acceptance.accept(api, source, [11, 12])
            self.assertNotIn('jobs/400/logs', api.transfers)

    def test_runner_name_fingerprint_alone_cannot_replace_distinct_api_runner_ids(self):
        for mode in ['same-id', 'same-fingerprint']:
            pairs, runners = self.pairs()
            key = ('hosted-common-export-cross-runner-v1', 123)
            if mode == 'same-id':
                runners[key]['consumer'] = runners[key]['producer']
            else:
                pairs[key]['consumer']['destination_runner_sha256'] = pairs[key]['consumer']['source_runner_sha256']
            with self.subTest(mode=mode), self.assertRaisesRegex(EvidenceError, 'portable_pair_isolation'):
                acceptance.validate_portable_pairs(pairs, runners)

    def test_catalog_covers_every_existing_native_job_template(self):
        expected = {'main': 15, 'go': 2, 'jvm': 8, 'oci': 2, 'upgrades': 2, 'portable': 2, 'library': 2, 'browser': 3,
                    'strict': 3, 'windows': 2, 'compose': 2, 'linux-install': 2, 'offline-media': 2, 'terraform-provider': 2,
                    'cargo': 2, 'cargo-public': 2, 'npm-search': 2, 'python-search': 2, 'oci-catalog': 2, 'maven-index': 2,
                    'nuget-proxy': 2, 'nuget-public': 2, 'debian-apt': 2, 'composer-hosted': 2, 'conda-hosted': 2, 'cran-hosted': 2,
                    'conda-proxy': 2, 'cocoapods-macos': 1, 'ci-identity': 1, 'editors': 2, 'assurance': 2, 'console-engines': 2,
                    'linux-service': 2}
        self.assertEqual(sum(expected.values()), 85)
        for filename, family in WORKFLOWS.items():
            specs = jobs(family)
            self.assertEqual(len(specs), expected[family])
            patterns = re.findall(r'^    name: (.+)$', (ROOT / '.github/workflows' / filename).read_text(), re.M)
            expanded = [re.escape(re.sub(r'\$\{\{[^}]+\}\}', 'OWNED_MATRIX', value)).replace('OWNED_MATRIX', '.+') for value in patterns]
            for name in specs:
                self.assertTrue(any(re.fullmatch(p, name) for p in expanded), (filename, name))

    def test_every_workflow_that_can_run_at_a_candidate_has_a_contract(self):
        # A push run outside the catalog makes discover() refuse the campaign.
        files = {path.name for path in (ROOT / '.github/workflows').iterdir()}
        self.assertEqual(files, set(WORKFLOWS) | {'qualification-acceptance.yml'})

    def test_assurance_log_requires_a_clean_scan_and_verified_provenance_once(self):
        stamp = '2026-12-22T05:00:00.0Z '
        lines = ['{"archives": 2, "findings": 0, "provenance_verified": true}',
                 'PASS: candidate scan clean with positive control; provenance attested and verified; tampered archives refused',
                 'PASS: cratectl images for linux/amd64 and linux/arm64 have no fixable high or critical vulnerability and no secret; the PostgreSQL image is reported']
        log = ''.join(stamp + line + '\n' for line in lines)
        for spec in jobs('assurance').values():
            acceptance.check_log(log.encode(), spec, Source())
            for bad in (log.replace('"findings": 0', '"findings": 1'), log.replace('"archives": 2', '"archives": 1'),
                        log.replace('true', 'false'), stamp + lines[0] + '\n', stamp + lines[1] + '\n', log + log,
                        log.replace(lines[2], ''), log + stamp + 'image finding: linux/amd64: a fixable vulnerability\n',
                        log + stamp + 'finding cratectl_linux_amd64.tar.gz GO-2026-0001 stdlib 1.27.5 7.5\n'):
                with self.subTest(bad=bad[-90:]), self.assertRaises(EvidenceError):
                    acceptance.check_log(bad.encode(), spec, Source())

    def test_console_log_names_every_engine_with_the_whole_suite(self):
        stamp = '2026-12-25T05:00:00.0Z '
        for spec in jobs('console-engines').values():
            lines = [f'{stamp}PASSED: {CONSOLE_CHECKS} assertions; real operator console{engine}; /owned/evidence/console-0123456789.json\n'
                     for engine in (' in firefox', ' in webkit', '')[:3 if spec['arch'] == 'arm64' else 2]]
            log = ''.join(lines)
            acceptance.check_log(log.encode(), spec, Source())
            for bad in (''.join(lines[1:]), ''.join(lines[:-1]), log + lines[0], log.replace('PASSED', 'FAILED', 1),
                        log.replace(str(CONSOLE_CHECKS), str(CONSOLE_CHECKS - 1), 1), log.replace(' in webkit', ' in firefox')):
                with self.subTest(arch=spec['arch'], bad=bad[-120:]), self.assertRaisesRegex(EvidenceError, 'console_engine_inventory'):
                    acceptance.check_log(bad.encode(), spec, Source())

    def test_service_log_names_every_check_once(self):
        stamp = '2026-12-25T05:00:00.0Z '
        lines = [f'{stamp}  "check {n} of a \\"service\\""' + ('' if n == SERVICE_CHECKS else ',') + '\n' for n in range(1, SERVICE_CHECKS + 1)]
        end = f'{stamp}PASS: {SERVICE_CHECKS} checks of cratectl as systemd services\n'
        # The rest of the report has another indent.
        log = f'{stamp} "status": "passed",\n{stamp}  "ready after a kill seconds": 0.2,\n' + ''.join(lines) + end
        for spec in jobs('linux-service').values():
            acceptance.check_log(log.encode(), spec, Source())
            for bad in (log.replace(lines[3], ''), log.replace(lines[3], lines[2]), log + lines[0], log.replace(end, ''), log + end):
                with self.subTest(bad=bad[-90:]), self.assertRaisesRegex(EvidenceError, 'linux_service_inventory'):
                    acceptance.check_log(bad.encode(), spec, Source())

    def test_campaign_binds_each_catalog_workflow_and_evidence_validator_once(self):
        paths = [*COMPATIBLE_FILES, *(path for group in OPTIONAL_CONTRACTS for path in group)]
        self.assertEqual(len(paths), len(set(paths)))
        expected = {'.github/workflows/' + name for name in WORKFLOWS} | set(VALIDATOR_FILES) | {
            'scripts/ci/linux_install_evidence.py', 'scripts/ci/offline_media_evidence.py',
            'scripts/ci/terraform_provider_evidence.py', 'scripts/ci/cargo_evidence.py', 'scripts/ci/bootstrap_cargo.py',
            'scripts/ci/cargo_public_evidence.py', 'scripts/ci/npm_search_evidence.py', 'scripts/ci/python_search_evidence.py',
            'scripts/ci/oci_repository_catalog_evidence.py', 'scripts/ci/maven_index_evidence.py',
            'scripts/ci/nuget_proxy_evidence.py', 'scripts/ci/nuget_public_evidence.py', 'scripts/ci/debian_apt_evidence.py',
            'scripts/ci/composer_hosted_evidence.py', 'scripts/ci/conda_hosted_evidence.py', 'scripts/ci/cran_hosted_evidence.py',
            'scripts/ci/conda_proxy_evidence.py', 'scripts/ci/editor_clients.sh', 'scripts/ci/candidate_assurance.sh',
            'scripts/ci/vsce/package.json', 'scripts/ci/vsce/package-lock.json',
            'scripts/ci/evidence_summary.py', 'scripts/conformance_go.py'}
        self.assertEqual(set(paths), expected)
        self.assertTrue(all((ROOT / path).is_file() for path in paths))

    def test_documentation_scope_keeps_runtime_skips_unselected_and_raw_context_private(self):
        api = API()
        result = acceptance.accept(api, Source(), [11])
        self.assertEqual(result['status'], 'passed')
        self.assertFalse(result['goal_complete'])
        self.assertFalse(result['broad_readiness'])
        self.assertEqual(len(result['jobs']), 2)
        self.assertEqual(result['unselected_runtime'], [{'run_id': 11, 'scope': 'runtime', 'jobs': 3}])
        self.assertEqual(set(result['unselected_workflows']), set(WORKFLOWS.values()) - {'main'})
        self.assertNotIn('owned-private-synthetic', json.dumps(result))
        self.assertEqual(api.snapshots, 2)

    def test_missing_duplicate_new_or_failed_runs_never_return_partial_acceptance(self):
        for kind in ['missing', 'duplicate', 'new', 'failed', 'pending', 'rerun', 'fork']:
            with self.subTest(kind=kind):
                api = API()
                identifiers = [11]
                if kind == 'missing':
                    identifiers = [12]
                elif kind == 'duplicate':
                    identifiers = [11, 11]
                elif kind == 'new':
                    api.change_snapshot = True
                elif kind == 'failed':
                    api.runs[0]['conclusion'] = 'failure'
                elif kind == 'pending':
                    api.runs[0]['status'] = 'in_progress'
                elif kind == 'rerun':
                    api.runs[0]['run_attempt'] = 2
                elif kind == 'fork':
                    api.runs[0]['head_repository']['full_name'] = 'owned-invalid/fork'
                with self.assertRaises(EvidenceError):
                    acceptance.accept(api, Source(), identifiers)

    def test_false_success_steps_foreign_jobs_missing_artifacts_and_empty_reports_refuse(self):
        for kind in ['step', 'skipped-required', 'foreign-job', 'missing-artifact', 'empty-records', 'unknown-field', 'wrong-native']:
            with self.subTest(kind=kind):
                api = API()
                if kind == 'step':
                    api.jobs[0]['steps'][0]['conclusion'] = 'skipped'
                elif kind == 'skipped-required':
                    api.jobs[1]['conclusion'] = 'skipped'
                elif kind == 'foreign-job':
                    api.jobs[-1]['head_sha'] = 'd' * 40
                elif kind == 'missing-artifact':
                    api.artifacts.pop()
                elif kind == 'empty-records':
                    api.security['records'] = []
                elif kind == 'unknown-field':
                    api.security['records'][0]['credential'] = 'owned-private-synthetic'
                elif kind == 'wrong-native':
                    api.jobs[1]['labels'] = ['self-hosted']
                if kind in ('empty-records', 'unknown-field'):
                    api.add_artifact(302, 'ci-summary-security', 'ci-evidence-summary.json', api.security)
                with self.assertRaises(EvidenceError):
                    acceptance.accept(api, Source(), [11])

    def test_new_kernel_control_and_native_inventory_markers_are_required(self):
        source = Source()
        source.paths = {'scripts/ci/prepare_owned_ports.py'}
        spec = next(iter(jobs('go').values()))
        package_lines = ('ok ctlplne.dev/cratectl/internal/server 1s\nok ctlplne.dev/cratectl/internal/store 1s\n' * 2)
        proof = {'profile': 'cratectl-owned-ci-ports-v1', 'source_sha256': hashlib.sha256(source('')).hexdigest(),
                 'machine': 'x86_64', 'owned_ports': [35432, 38443],
                 'kernel_controls': [{'mode': 'unreserved', 'automatic_uses_owned_port': True, 'explicit_bind_succeeds': False},
                                     {'mode': 'reserved', 'automatic_uses_owned_port': False, 'explicit_bind_succeeds': True}]}
        acceptance.check_log((package_lines + json.dumps(proof)).encode(), spec, source)
        for raw in [package_lines, package_lines + json.dumps({**proof, 'kernel_controls': []}),
                    package_lines + json.dumps(proof) * 2, package_lines + '--- SKIP: owned',
                    'ok ctlplne.dev/cratectl/internal/server 1s\n' + json.dumps(proof)]:
            with self.assertRaises(EvidenceError):
                acceptance.check_log(raw.encode(), spec, source)

    def test_native_package_passes_are_counted_per_package_in_either_form(self):
        source = Source()
        legacy = ''.join(f'ok  \tctlplne.dev/cratectl/internal/{p}\t1.0s\n' for p in ('store', 'server', 'conformance', 'observability'))
        summarized = ''.join(f'2026-12-19T23:02:11.0Z PASS ctlplne.dev/cratectl/internal/{p} ({s}s): {n} passed, 0 failed, 0 skipped\n'
                             for p, s, n in (('store', '528.46', 307), ('server', '5323.09', 650), ('conformance', '24.73', 3),
                                             ('observability', '6.64', 13)))
        specs = [s for s in jobs('main').values() if s['kind'] in acceptance.NATIVE_KINDS]
        self.assertEqual(len(specs), 4 * INTEGRATION_PARTS)
        for spec in specs:
            acceptance.check_log(legacy.encode(), spec, source)
            acceptance.check_log(summarized.encode(), spec, source)
        store_line = summarized.splitlines(keepends=True)[0]
        for raw in [summarized.replace('650 passed, 0 failed', '649 passed, 1 failed', 1),
                    summarized.replace('307 passed, 0 failed, 0 skipped', '306 passed, 0 failed, 1 skipped', 1),
                    summarized.replace('PASS ctlplne.dev/cratectl/internal/conformance', 'FAIL ctlplne.dev/cratectl/internal/conformance', 1),
                    summarized.replace('): 3 passed', '): 0 passed', 1),
                    summarized + legacy, summarized * 2, legacy * 2, store_line * 3, summarized.split('PASS ctlplne.dev/cratectl/internal/server', 1)[0],
                    legacy.replace('internal/server', 'internal/servers', 1), legacy + store_line]:
            for spec in specs:
                with self.subTest(raw=raw[:120], kind=spec['kind']), self.assertRaises(EvidenceError):
                    acceptance.check_log(raw.encode(), spec, source)

    def test_native_log_binds_each_test_to_its_package_and_phase(self):
        source = Source()
        packages = ('store', 'server', 'conformance', 'observability')
        # Every package has a case in each part, and the server package another one.
        def named(prefix, part):
            return next(prefix + str(n) for n in range(100) if integration_part(prefix + str(n)) == part)
        source.native_cases = {(p, named('TestShared', part)) for p in packages for part in range(1, INTEGRATION_PARTS + 1)}
        source.native_cases |= {('server', named('FuzzMetadata', part)) for part in range(1, INTEGRATION_PARTS + 1)}
        stamp = '2026-12-21T01:04:02.0Z '

        def phase(name, part):
            cases = sorted((p, name) for p, name in source.native_cases if integration_part(name) == part)
            lines = [f'--- PASS: {name} (0.10s) [ctlplne.dev/cratectl/internal/{p}]' for p, name in cases]
            lines += [f'PASS ctlplne.dev/cratectl/internal/{p} (1.0s): {2 if p == "server" else 1} passed, 0 failed, 0 skipped'
                      for p in packages]
            return lines, ''.join(stamp + line + '\n' for line in ['##[group]Run make ' + name, *lines])
        logs = {(race, part): phase('integration-race' if race else 'integration', part) for race in (False, True) for part in range(1, INTEGRATION_PARTS + 1)}
        checked = 0
        for spec in jobs('main').values():
            if spec['kind'] not in acceptance.NATIVE_KINDS:
                continue
            checked += 1
            own = (spec['kind'] == 'native-race', spec['part'])
            lines, good = logs[own]
            acceptance.check_log(good.encode(), spec, source)
            # Each job proves its own part of its own pass; no other can stand for it.
            fuzz = named('FuzzMetadata', spec['part'])
            others = [log for key, (_, log) in logs.items() if key != own]
            for bad in ('', *others, *(good + other for other in others), good + good, good.replace(lines[0], ''),
                        good.replace(lines[0], lines[1]), good.replace(fuzz, 'TestOther'),
                        good.replace('2 passed', '1 passed'), good.replace(lines[-1], ''),
                        good.replace('/observability]', '/store]'), good + stamp + lines[0],
                        good + stamp + '--- UNFINISHED: TestOther [ctlplne.dev/cratectl/internal/server]'):
                with self.subTest(kind=spec['kind'], part=spec['part'], bad=bad[-120:]), self.assertRaises(EvidenceError):
                    acceptance.check_log(bad.encode(), spec, source)
        self.assertEqual(checked, 4 * INTEGRATION_PARTS)

    def test_the_parts_cover_every_integration_test_once(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        self.assertIn('part: [' + ', '.join(str(n) for n in range(1, INTEGRATION_PARTS + 1)) + ']', workflow)
        self.assertEqual(workflow.count('INTEGRATION_PART=${{ matrix.part }}'), 2)
        parts = [integration_tests(n) for n in range(1, INTEGRATION_PARTS + 1)]
        everything = [name for names in parts for name in names]
        self.assertEqual(len(everything), len(set(everything)))
        for package in INTEGRATION_PACKAGES:
            cases = {name for path in (ROOT / 'internal' / package).glob('*_test.go')
                     for _, name in acceptance.native_file_cases(package, path.read_text())}
            self.assertLessEqual(cases, set(everything))
            for names in parts:
                # A package without a test in a part would report none.
                self.assertTrue(cases & set(names), package)
        # What a shell passes on as one argument.
        for names in parts:
            self.assertLess(len('|'.join(names)), 100000)
        # The parts are of similar size, and so of similar length.
        self.assertLess(max(map(len, parts)), 1.15 * min(map(len, parts)))

    def test_native_cases_follow_build_tags_and_declared_architecture(self):
        body = "func TestHosted(t *testing.T) {}\nfunc FuzzData(f *testing.F) {}\n"
        for constraint in ('', '//go:build integration\n', '//go:build integration && (darwin || linux)\n'):
            self.assertEqual(acceptance.native_file_cases('server', constraint + body),
                             {('server', 'TestHosted'), ('server', 'FuzzData')})
        self.assertEqual(acceptance.native_file_cases('server', '//go:build integration && github_oidc\n' + body), set())
        with self.assertRaises(EvidenceError):
            acceptance.native_file_cases('server', '//go:build windows\n' + body)
        # What the editor journeys share may hold helpers and no test, which no
        # step would be seen to run.
        shared = '//go:build integration && (vsce || jetbrains_ide || jf_agent)\n'
        self.assertEqual(acceptance.native_file_cases('server', shared + 'func runTemplate(t *testing.T) {}\n'), set())
        for refused in (shared + body, shared.replace('vsce || ', '') + 'func helper() {}\n'):
            with self.assertRaises(EvidenceError):
                acceptance.native_file_cases('server', refused)

    def test_every_test_file_has_a_reviewed_build_constraint(self):
        for package in ('store', 'server', 'conformance', 'observability'):
            for path in sorted((ROOT / 'internal' / package).glob('*_test.go')):
                with self.subTest(path=path.name):
                    acceptance.native_file_cases(package, path.read_text())

        class Scoped(Source):
            paths = {'.github/workflows/ci.yml'}
            native_cases = {('server', 'TestHosted'), ('server', 'TestVagrant')}

            def __call__(self, name):
                return (b" - arch: amd64\n   runner: ubuntu-24.04\n   not_native: ''\n"
                        b" - arch: arm64\n   runner: ubuntu-24.04-arm\n   not_native: '^(TestVagrant)$'\n")

        for step in ('integration', 'integration-race'):
            log = (f'2026-12-21T00:00:00Z ##[group]Run make {step} BINDIR=.cache/ci-build\n'
                   '2026-12-21T00:00:01Z --- PASS: TestHosted (1.00s) [ctlplne.dev/cratectl/internal/server]\n'
                   '2026-12-21T00:00:02Z PASS ctlplne.dev/cratectl/internal/server (1.00s): 1 passed, 0 failed, 0 skipped\n')
            part = integration_part('TestHosted')
            self.assertEqual(acceptance.native_outcomes(log, Scoped(), 'arm64', step, part), [('server', 'TestHosted')])
            # On amd64 the other test runs too, in this part or in the next.
            for other in ({part} if integration_part('TestVagrant') == part else {integration_part('TestVagrant')}):
                with self.assertRaises(EvidenceError):
                    acceptance.native_outcomes(log, Scoped(), 'amd64', step, other)

    def test_editor_log_names_every_tagged_journey_and_client_release(self):
        source = Source()
        source.editor_cases = {('server', 'TestVSCodiumReplica'), ('server', 'TestJFPluginReplica')}
        stamp = '2026-12-22T05:00:00.0Z '
        clients = {'amd64': 'x64', 'arm64': 'arm64'}
        for spec in jobs('editors').values():
            versions = ['PASS: VSCodium 1.143.17232 c072cf642cbbadabefa22f39c58cc902a8b7427f ' + clients[spec['arch']] + ' ',
                        'PASS: vsce 4.1.1', 'PASS: IntelliJ IC 2025.2.6.6 252.28539.187', 'PASS: jf version 2.121.0', 'PASS: codex-cli 0.180.0']
            result = [f'--- PASS: {name} (1.20s) [ctlplne.dev/cratectl/internal/{p}]' for p, name in sorted(source.editor_cases)]
            result.append('PASS ctlplne.dev/cratectl/internal/server (9.0s): 2 passed, 0 failed, 0 skipped')
            lines = ['##[group]Run bash scripts/ci/editor_clients.sh', *versions]
            for step in ('editor-clients', 'editor-clients-race'):
                lines += ['##[group]Run make ' + step + ' BINDIR=.cache/ci-build', *result]
            log = ''.join(stamp + line + '\n' for line in lines)
            acceptance.check_log(log.encode(), spec, source)
            other = 'arm64' if spec['arch'] == 'amd64' else 'x64'
            for bad in (log.replace('4.1.1', '4.1.2'), log.replace('jf version 2.121.0', 'jf version 2.122.0'), log.replace('codex-cli 0.180.0', 'codex-cli 0.181.0'),
                        log.replace('7427f ' + clients[spec['arch']], '7427f ' + other), log.replace(stamp + versions[2] + '\n', ''),
                        log + stamp + versions[1] + '\n', log.replace('make editor-clients-race', 'make editor-clients'),
                        log.replace('make editor-clients', 'make integration'), log.replace(result[0], '', 1),
                        log.replace('TestVSCodiumReplica', 'TestVSCodiumOther'), log.replace('2 passed', '1 passed', 1),
                        log + stamp + '--- SKIP: TestVSCodiumReplica (0.00s) [ctlplne.dev/cratectl/internal/server]\n'):
                with self.subTest(arch=spec['arch'], bad=bad[-90:]), self.assertRaises(EvidenceError):
                    acceptance.check_log(bad.encode(), spec, source)
            source_without = Source()
            source_without.editor_cases = set()
            with self.assertRaisesRegex(EvidenceError, 'editor_client_inventory'):
                acceptance.check_log(log.encode(), spec, source_without)

    def test_editor_steps_select_exactly_the_tagged_journeys(self):
        makefile = (ROOT / 'Makefile').read_text()
        tags, pattern = re.search(r"^editor_clients = -tags='integration ([a-z_ ]+)' -run '([^']+)' \./internal/server$", makefile, re.M).groups()
        self.assertEqual([['integration && ' + tag] for tag in tags.split()], acceptance.EDITOR_CONSTRAINTS)
        tagged, others = set(), set()
        for path in (ROOT / 'internal/server').glob('*_test.go'):
            body = path.read_text()
            cases = acceptance.editor_file_cases('server', body)
            tagged |= cases
            if not cases:
                others |= acceptance.file_tests('server', body)
            else:
                self.assertEqual(acceptance.native_file_cases('server', body), set(), path.name)
        self.assertGreaterEqual(len(tagged), 14)
        self.assertEqual({name for _, name in tagged if not re.search(pattern, name)}, set())
        self.assertEqual({name for _, name in others if re.search(pattern, name)}, set())

    def test_stock_analyzers_must_pass_twice_on_linux(self):
        class Scanner(Source):
            paths = {'.github/workflows/ci.yml'}

            def __call__(self, name):
                return b'go test -tags sandbox_tools -run ^TestScannerSandboxRunsStockAnalyzers$'

        line = b'2026-12-21T00:00:00Z --- PASS: TestScannerSandboxRunsStockAnalyzers (29.06s)\n'
        for spec in jobs('main').values():
            if spec['kind'] != 'source':
                continue
            self.assertEqual(spec['platform'][1], 'Linux')
            acceptance.check_log(line * 2, spec, Scanner())
            acceptance.check_log(b'', spec, Source())
            for count in (0, 1, 3):
                with self.assertRaises(EvidenceError):
                    acceptance.check_log(line * count, spec, Scanner())

    def test_one_macos_job_proves_the_unit_and_fuzz_checks(self):
        text = (ROOT / '.github/workflows/ci.yml').read_text()
        self.assertEqual(text.count('runner: macos-15'), 1)
        source_job = text[text.index('\n  source:\n'):text.index('\n  fuzz:\n')]
        self.assertIn('runner: macos-15', source_job)
        self.assertIn("""      - name: Exercise every checked-in fuzz target on this native runner
        if: runner.os == 'macOS'
        run: python3 scripts/ci/fuzz_go.py
""", source_job)
        macos = {name: spec for name, spec in jobs('main').items() if spec['platform'][1] == 'macOS'}
        self.assertEqual(list(macos), ['Source and unit (darwin-arm64)'])
        spec = macos['Source and unit (darwin-arm64)']
        linux = jobs('main')
        self.assertEqual(spec['required'], linux['Source and unit (arm64)']['required']
                         + linux['Bounded native Go fuzz (arm64)']['required'])
        source = Source()
        count = str(source.inventory['fuzz_targets'])
        log = (f'2026-12-23T17:00:00Z Native Darwin arm64: {count} Go fuzz targets, 5 seconds each\n'
               f'2026-12-23T17:05:00Z PASS: {count} bounded native Go fuzz targets\n')
        acceptance.check_log(log.encode(), spec, source)
        for raw in ['', log.splitlines()[0], log.splitlines()[1], log.replace('Darwin arm64', 'Linux aarch64'),
                    log.replace(count, '1')]:
            with self.subTest(raw=raw[-80:]), self.assertRaises(EvidenceError):
                acceptance.check_log(raw.encode(), spec, source)

    def test_cocoapods_macos_log_names_every_candidate_journey_once(self):
        source = Source()
        source.cocoapods = ['TestCocoaPodsGovernanceWithStockPod', 'TestCocoaPodsTrunkPushWithStockPod']
        spec = jobs('cocoapods-macos')['Stock CocoaPods and real PostgreSQL (darwin-arm64)']
        log = ('2026-12-20T05:00:00.0Z --- PASS: TestCocoaPodsGovernanceWithStockPod (4.58s)\n'
               '2026-12-20T05:00:05.0Z --- PASS: TestCocoaPodsTrunkPushWithStockPod (5.51s)\n'
               '2026-12-20T05:00:06.0Z PASS: 2 tests, 0 failures, 0 skips\n')
        stamp = '2026-12-20T05:00:07.0Z '
        restart = 'TestSwiftSurviveDaemonRestartAndInterruptedPublication'
        proxy = 'TestSwiftProxyWithStockSwiftPMVerifiesReleasesAcrossPolicyAndOutage'
        for name, routes in [(restart, ['group-before', 'hosted', 'group-after']), (proxy, ['proxy'])]:
            for route in routes:
                for client in ['Xcode', 'SwiftPM']:
                    log += f'{stamp}--- PASS: {name}/{client}-{route} (1.20s)\n'
            log += f'{stamp}--- PASS: {name} (11.0s)\n'
        log += stamp + 'PASS: 2 tests, 0 failures, 0 skips\n'
        installed = f"{stamp}PASSED: {NATIVE_COUNTS['installation']} assertions; blank native install with trusted TLS\n"
        journeys = [f'{stamp}--- PASS: {name} (9.0s)\n' for name in MACOS_JOURNEYS]
        log += installed + ''.join(journeys) + f'{stamp}PASS: {len(MACOS_JOURNEYS)} tests, 0 failures, 0 skips\n'
        acceptance.check_log(log.encode(), spec, source)
        for raw in [log.replace(installed, ''), log.replace(installed, installed.replace('PASSED: ', 'PASSED: 1')), log.replace(journeys[0], ''), log.replace(journeys[1], journeys[2]),
                    log.replace(f'PASS: {len(MACOS_JOURNEYS)} tests', 'PASS: 1 tests'),
                    log.replace('--- PASS: TestCocoaPodsTrunkPushWithStockPod', '--- FAIL: TestCocoaPodsTrunkPushWithStockPod'),
                    log.replace('PASS: 2 tests', 'PASS: 1 tests'), log.split('2026-12-20T05:00:05')[0] + 'PASS: 2 tests, 0 failures, 0 skips\n',
                    log + log, log.replace('0 skips', '1 skips'), log.replace('Xcode-proxy', 'SwiftPM-proxy'),
                    log.replace('Xcode-group-after', 'Xcode-group-before'), log.replace('SwiftPM-hosted', 'SwiftPM-other'),
                    log.replace('--- PASS: ' + proxy + ' (', '--- PASS: AnotherTest (')]:
            with self.subTest(raw=raw[-80:]), self.assertRaises(EvidenceError):
                acceptance.check_log(raw.encode(), spec, source)
        source.cocoapods = []
        with self.assertRaises(EvidenceError):
            acceptance.check_log(log.encode(), spec, source)

    def test_native_swift_release_and_architecture_are_bound_to_the_job(self):
        source = Source()
        path = 'scripts/ci/bootstrap_linux.sh'
        source.paths = {path}
        bootstrap = (ROOT / path).read_text()
        check = bootstrap[bootstrap.index('  swift_version='):bootstrap.index('\nfi\n.cache/postgresql', bootstrap.index('  swift_version='))]
        log = ''.join(f'ok  \tctlplne.dev/cratectl/internal/{p}\t1.0s\n' for p in ('store', 'server', 'conformance'))
        for spec in jobs('main').values():
            if spec['kind'] not in acceptance.NATIVE_KINDS:
                continue
            arch = spec['arch']
            cpu = {'amd64': 'x86_64', 'arm64': 'aarch64'}[arch]
            version = f'Swift version 6.4.3 (swift-6.4.3-RELEASE)\nTarget: {cpu}-unknown-linux-gnu'
            def run(value):
                return subprocess.run(['bash', '-ec', 'swift() { echo "$OUTPUT"; }\n' + check],
                                      env={'PATH': '/usr/bin:/bin', 'OUTPUT': value, 'architecture': arch},
                                      text=True, capture_output=True, timeout=5)
            good = run(version)
            self.assertEqual(good.returncode, 0, good.stderr)
            marker = '2026-12-21T01:04:02Z ' + good.stdout.splitlines()[-1] + '\n'
            acceptance.check_log((log + marker).encode(), spec, source)
            for changed in [version.replace('6.4.3', '6.4.2'), version.replace('RELEASE', 'SNAPSHOT'), version.replace(cpu, 'other')]:
                self.assertNotEqual(run(changed).returncode, 0)
            for bad in ['', marker * 2, marker.replace(cpu, 'other'), marker.replace('6.4.3', '6.4.2')]:
                with self.assertRaises(EvidenceError):
                    acceptance.check_log((log + bad).encode(), spec, source)

    def test_ci_identity_log_names_the_live_exchange_once(self):
        spec = jobs('ci-identity')['Live GitHub Actions identity exchange with real PostgreSQL']
        log = ('2026-12-20T05:00:00.0Z --- PASS: TestWorkloadIdentityExchangeWithALiveGitHubActionsToken (6.12s) [ctlplne.dev/cratectl/internal/server]\n'
               '2026-12-20T05:00:01.0Z PASS ctlplne.dev/cratectl/internal/server (6.40s): 1 passed, 0 failed, 0 skipped\n')
        acceptance.check_log(log.encode(), spec, Source())
        for raw in [log.replace('--- PASS:', '--- FAIL:'), log.replace('1 passed, 0 failed, 0 skipped', '0 passed, 0 failed, 1 skipped'),
                    log + log, log.split('2026-12-20T05:00:01')[0],
                    log + '2026-12-20T05:00:02.0Z --- PASS: TestOther (0.01s) [ctlplne.dev/cratectl/internal/server]\n']:
            with self.subTest(raw=raw[-80:]), self.assertRaises(EvidenceError):
                acceptance.check_log(raw.encode(), spec, Source())

    def test_portable_transfer_requires_bounded_exact_source_metadata(self):
        artifact = {'id': 301, 'size_in_bytes': 5000, 'expired': False,
                    'workflow_run': {'id': 11, 'head_sha': CANDIDATE}, 'digest': 'sha256:' + 'c' * 64}
        result = acceptance.artifact_metadata(artifact, CANDIDATE, 11, 26 << 20)
        self.assertEqual(result, {'artifact_id': 301, 'archive_bytes': 5000, 'reported_archive_sha256': 'c' * 64})
        for change in [{'size_in_bytes': 27 << 20}, {'expired': True}, {'digest': None},
                       {'workflow_run': {'id': 12, 'head_sha': CANDIDATE}},
                       {'workflow_run': {'id': 11, 'head_sha': 'b' * 40}}]:
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                acceptance.artifact_metadata({**artifact, **change}, CANDIDATE, 11, 26 << 20)
        with self.assertRaises(EvidenceError):
            acceptance.artifact_metadata(None, CANDIDATE, 11, 26 << 20)

    def test_late_verifier_error_discards_passed_body_and_dispatch_guard_never_fetches(self):
        environment = {'CRATECTL_CAMPAIGN_CANDIDATE': CANDIDATE, 'CRATECTL_CAMPAIGN_RUN_IDS': '[11]',
                       'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REF': 'refs/heads/main',
                       'GITHUB_REPOSITORY': REPOSITORY, 'RUNNER_ENVIRONMENT': 'github-hosted', 'GITHUB_ACTIONS': 'true',
                       'RUNNER_OS': 'Linux', 'RUNNER_ARCH': 'X64', 'GITHUB_RUN_ATTEMPT': '1',
                       'GITHUB_SHA': Source.verifier, 'GITHUB_RUN_ID': 'owned-private-synthetic'}
        for event in ['workflow_dispatch', 'pull_request']:
            with self.subTest(event=event), tempfile.TemporaryDirectory(prefix='cratectl-verdict-') as directory:
                with patch.object(acceptance, 'ROOT', Path(directory)), patch.dict(os.environ, {**environment, 'GITHUB_EVENT_NAME': event}, clear=True), patch.object(acceptance, 'Source', return_value=Source()) as constructor, patch.object(acceptance, 'GitHubEvidenceClient', return_value=API()):
                    self.assertEqual(acceptance.main(), 1)
                    result = json.loads((Path(directory) / '.cache/ci-campaign-verdict.json').read_text())
                    self.assertEqual(result['status'], 'not_accepted')
                    self.assertNotIn('jobs', result)
                    self.assertNotIn('owned-private-synthetic', json.dumps(result))
                    if event == 'pull_request':
                        constructor.assert_not_called()


if __name__ == '__main__':
    unittest.main()
