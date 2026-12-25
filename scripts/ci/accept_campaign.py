#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Read-only exact-source campaign acceptance, manually dispatched on main."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
from collections import Counter

from campaign_contract import COMPATIBLE_FILES, MACOS_JOURNEYS, OPTIONAL_CONTRACTS, WORKFLOWS, integration_part, jobs as job_contracts
from campaign_reports import CONSOLE_CHECKS, NATIVE_COUNTS, SERVICE_CHECKS, declared_not_native, validate_custom, validate_summary
from compose_evidence import CHECKS as COMPOSE_CHECKS
from linux_install_evidence import CHECKS as LINUX_INSTALL_CHECKS
from terraform_provider_evidence import BASE_CHECKS as IAC_BASE, CLIENT_CHECKS as IAC_CHECKS
from cargo_evidence import CHECKS as CARGO_CHECKS
from cargo_public_evidence import CHECKS as CARGO_PUBLIC_CHECKS
from debian_apt_evidence import (APT_CHECKS as DEBIAN_APT_CHECKS, APT_SUITE_CHECKS as DEBIAN_SUITE_CHECKS,
                                 suite_selected as debian_suite_selected)
from composer_hosted_evidence import (CHECKS as COMPOSER_HOSTED_CHECKS, GROUP_CHECKS as COMPOSER_GROUP_CHECKS,
                                      PROXY_CHECKS as COMPOSER_PROXY_CHECKS, VERSION_CHECKS as COMPOSER_VERSION_CHECKS,
                                      SEARCH_CHECKS as COMPOSER_SEARCH_CHECKS, search_selected as composer_search_selected,
                                      LIFECYCLE_CHECKS as COMPOSER_LIFECYCLE_CHECKS, lifecycle_selected as composer_lifecycle_selected,
                                      group_selected as composer_group_selected, proxy_selected as composer_proxy_selected,
                                      versions_selected as composer_versions_selected)
from conda_hosted_evidence import (CHECKS as CONDA_HOSTED_CHECKS, GROUP_CHECKS as CONDA_GROUP_CHECKS,
                                  MODERN_CHECKS as CONDA_MODERN_CHECKS,
                                  MODERN_GROUP_CHECKS as CONDA_MODERN_GROUP_CHECKS,
                                  selected_scopes as conda_selected_scopes)
from cran_hosted_evidence import (CHECKS as CRAN_HOSTED_CHECKS, INSTALL_CHECKS as CRAN_INSTALL_CHECKS,
                                 HISTORY_CHECKS as CRAN_HISTORY_CHECKS, GROUP_CHECKS as CRAN_GROUP_CHECKS,
                                 PROXY_CHECKS as CRAN_PROXY_CHECKS,
                                 selected_scopes as cran_selected_scopes)
from npm_search_evidence import HOSTED_CHECKS as NPM_HOSTED, CACHED_CHECKS as NPM_CACHED
from python_search_evidence import HOSTED_CHECKS as PYTHON_HOSTED, CACHED_CHECKS as PYTHON_CACHED
from oci_repository_catalog_evidence import (CACHED_CHECKS as OCI_CACHED_CHECKS, CATALOG_CHECKS as OCI_CATALOG_CHECKS,
                                             GROUP_CHECKS as OCI_GROUP_CHECKS, cached_selected as oci_cached_selected)
from maven_index_evidence import (CACHED_CHECKS as MAVEN_CACHED_CHECKS, GROUP_CHECKS as MAVEN_GROUP_CHECKS,
                                  MAVEN_INDEX_CHECKS, cached_selected as maven_cached_selected)
from nuget_proxy_evidence import (CHECKS as NUGET_PROXY_CHECKS, COMBINED_CHECKS as NUGET_COMBINED_CHECKS,
                                  combined_selected as nuget_combined_selected)
from nuget_public_evidence import CHECKS as NUGET_PUBLIC_CHECKS
from campaign_transport import (EvidenceError, GitHubEvidenceClient, LOG_BYTES,
                                REPOSITORY, artifact_json, require, strict_json)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from bounded_client import run_owned_client

SHA = re.compile('[a-f0-9]{40}')
# Schema generations whose baselines and jobs were reviewed. A new migration
# joins them only together with its baseline below and its jobs.
REVIEWED_SCHEMAS = (17, 18, 19, 20, 21, 22, 23)
SCHEMA17_UPGRADE_WORKFLOW_SHA256 = 'e4a0131a608b12834014c54df68dd35875dc15d7c05a4e66287fac3b4324db22'
SCHEMA17_SUMMARY_SHA256 = 'fe806ef5b8712bee40c7c89e40ba3348a8640445518edaab228c7b26f9971fb3'
PATCHED_POSTGRES = b'docker.io/library/postgres:16.16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93'


def compatible_contract(name, original, current, schema):
    digest = hashlib.sha256(original).hexdigest()
    entry = {'path': name, 'sha256': digest}
    if original == current:
        return entry
    # Two exact frozen boundaries only. Original jobs retain their original
    # schema17 step/report/16-binary contract; the new bound never upgrades them
    # into schema18 evidence. Arbitrary changed extractor/workflow bytes refuse.
    approved, expected, label = None, None, None
    if name == '.github/workflows/upgrade-qualification.yml':
        expected, label = SCHEMA17_UPGRADE_WORKFLOW_SHA256, 'frozen-schema17-upgrade-workflow'
        approved = original.replace('schema 2–16 upgrade'.encode(), 'schema 2–17 upgrade'.encode()).replace(b'14 15 16; do', b'14 15 16 17; do')
        patched = approved.replace(b'image: postgres:16.15-alpine', b'image: ' + PATCHED_POSTGRES)
        extended = patched.replace('schema 2–17 upgrade'.encode(), 'schema 2–18 upgrade'.encode()).replace(b'15 16 17; do', b'15 16 17 18; do')
        extended19 = extended.replace('schema 2–18 upgrade'.encode(), 'schema 2–19 upgrade'.encode()).replace(b'16 17 18; do', b'16 17 18 19; do')
        extended20 = extended19.replace('schema 2–19 upgrade'.encode(), 'schema 2–20 upgrade'.encode()).replace(b'17 18 19; do', b'17 18 19 20; do')
        extended21 = extended20.replace('schema 2–20 upgrade'.encode(), 'schema 2–21 upgrade'.encode()).replace(b'18 19 20; do', b'18 19 20 21; do')
        extended22 = extended21.replace('schema 2–21 upgrade'.encode(), 'schema 2–22 upgrade'.encode()).replace(b'19 20 21; do', b'19 20 21 22; do')
        if current in (patched, extended, extended19, extended20, extended21, extended22):
            # Historical records retain their original job and database contract.
            approved = current
    elif name == 'scripts/ci/evidence_summary.py':
        expected, label = SCHEMA17_SUMMARY_SHA256, 'frozen-schema17-summary-baseline-bound'
        approved = original.replace(b"len(report['baselines']) > 16", b"len(report['baselines']) > 17").replace(b'*range(2, 17)', b'*range(2, 18)')
    require(schema == 17 and expected == digest and approved == current, 'unsupported_source_contract_revision')
    entry.update(verifier_sha256=hashlib.sha256(current).hexdigest(), compatibility=label)
    return entry


def validate_baselines(baselines, schema):
    # Explicit reviewed schema generations only. Adding a migration does not
    # silently admit a missing historical daemon or a smaller older campaign.
    require(schema in REVIEWED_SCHEMAS and isinstance(baselines, list)
            and len(baselines) == schema - 1
            and all(isinstance(row, dict) for row in baselines)
            and [row.get('schema') for row in baselines] == [None, *range(2, schema)], 'unsupported_baseline_inventory')
    if schema >= 18:
        require(baselines[16] == {
            'schema': 17, 'source': 'bb6f7288f3ec9df94c3f3100b9a5b2df81df64d0',
            'binary': '.cache/go-requirement-schema17-bb6f728-production/cratectld'}, 'unqualified_schema17_baseline')
    if schema >= 19:
        require(baselines[17] == {
            'schema': 18, 'source': 'b88d397eea710c2046cade98d140f604e09adb73',
            'binary': '.cache/go-requirement-schema18-b88d397-production/cratectld'}, 'unqualified_schema18_baseline')
    if schema >= 20:
        require(baselines[18] == {
            'schema': 19, 'source': '586eb5d983b9f599db753506ba0d73c674ef6e95',
            'binary': '.cache/cargo-owners-schema19-586eb5d-production/cratectld'}, 'unqualified_schema19_baseline')
    if schema >= 21:
        require(baselines[19] == {
            'schema': 20, 'source': '5a760529a5360259ae42239005ae9a95c27e9c72',
            'binary': '.cache/accepted-schema20-5a76052-production/cratectld'}, 'unqualified_schema20_baseline')
    if schema >= 22:
        require(baselines[20] == {
            'schema': 21, 'source': '9601b37e9ec49668fda127c38bc610a112f87016',
            'binary': '.cache/accepted-schema21-9601b37-production/cratectld'}, 'unqualified_schema21_baseline')
    if schema == 23:
        require(baselines[-1] == {
            'schema': 22, 'source': 'e092eeedfc7e78dbe9907d7080c7f39e3e85641b',
            'binary': '.cache/accepted-schema22-e092eee-production/cratectld'}, 'unqualified_schema22_baseline')


def git_bytes(arguments):
    output = io.BytesIO()
    code, _ = run_owned_client(['git', '--no-replace-objects', '-c', 'core.pager=cat', *arguments],
                               ROOT, {'PATH': os.environ['PATH'], 'GIT_CONFIG_NOSYSTEM': '1',
                                      'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'},
                               timeout=30, output_limit=8 << 20, capture_limit=1, output_sink=output)
    require(code == 0, 'candidate_git_unavailable')
    return output.getvalue()


class Source:
    def __init__(self, candidate):
        require(isinstance(candidate, str) and SHA.fullmatch(candidate), 'candidate_identity')
        self.candidate = candidate
        self.verifier = git_bytes(['rev-parse', 'HEAD']).decode().strip()
        require(SHA.fullmatch(self.verifier), 'verifier_identity')
        git_bytes(['merge-base', '--is-ancestor', candidate, self.verifier])
        require(not git_bytes(['status', '--porcelain']), 'verifier_dirty')
        owners = git_bytes(['log', '--format=%an <%ae>|%cn <%ce>', self.verifier]).decode().splitlines()
        expected = 'imfeelingtheagi <288773099+imfeelingtheagi@users.noreply.github.com>'
        require(owners and all(line == expected + '|' + expected for line in owners), 'commit_owner_identity')
        self.paths = set(git_bytes(['ls-tree', '-r', '--name-only', '-z', candidate]).decode().strip('\0').split('\0'))
        require(0 < len(self.paths) <= 20000, 'candidate_file_inventory')
        self.cache = {}
        self.remaining = 64 << 20
        targets = re.findall(rb'^CURRENT_SCHEMA = (\d+)$', self('scripts/qualification_contract.py'), re.M)
        require(len(targets) == 1 and int(targets[0]) in REVIEWED_SCHEMAS, 'unsupported_schema_target')
        self.schema = int(targets[0])
        self.compatibility = []
        optional = []
        for group in OPTIONAL_CONTRACTS:
            present = group & self.paths
            require(not present or present == group, 'incomplete_optional_campaign_contract')
            optional.extend(sorted(present))
        for name in [*COMPATIBLE_FILES, *optional]:
            current = (ROOT / name).read_bytes()
            self.compatibility.append(compatible_contract(name, self(name), current, self.schema))
        self.baselines = strict_json(self('docs/qualification/upgrade-baselines.json'))['baselines']
        validate_baselines(self.baselines, self.schema)
        pg, go, fuzz = [], [], []
        # The --packages reporter emits every top-level test and fuzz seed
        # target, including ordinary unit tests compiled with -tags=integration.
        self.native_cases = set() if b'go_test_outcomes.py --packages' in self('Makefile') else None
        self.editor_cases = set()
        for name in sorted(self.paths):
            if not name.endswith('_test.go') or not name.startswith(('internal/', 'cmd/')):
                continue
            body = self(name).decode()
            package = re.fullmatch(r'internal/(store|server|conformance|observability)/[^/]+_test.go', name)
            if package and self.native_cases is not None:
                self.native_cases.update(native_file_cases(package[1], body))
            if package:
                self.editor_cases.update(editor_file_cases(package[1], body))
            fuzz.extend((name, n) for n in re.findall(r'^func\s+(Fuzz\w+)\s*\(', body, re.M))
            if re.fullmatch(r'internal/(store|server|conformance)/.*_integration_test.go', name):
                require(not re.search(r'\.Skip(?:f|Now)?\s*\(', body), 'source_integration_skip')
                functions = re.findall(r'^func\s+(Test\w+)\s*\(', body, re.M)
                pg.extend((name, n) for n in functions)
                if re.fullmatch(r'internal/(store|server)/go_module.*_integration_test.go', name):
                    go.extend((name, n) for n in functions if n.startswith('TestGoModule'))
        # These bounds only catch a misread source tree. Each fuzz job must report
        # exactly the number of targets found here.
        require(0 < len(pg) <= 10000 and 0 < len(go) <= len(pg) and 0 < len(fuzz) <= 250, 'source_test_inventory')
        # The macOS CocoaPods workflow runs every server CocoaPods journey.
        self.cocoapods = sorted(n for name, n in pg if name.startswith('internal/server/') and n.startswith('TestCocoaPods'))
        require(b'.Skip' not in self('internal/testdb/database.go'), 'source_database_skip')
        self.inventory = {'integration_functions': len(pg), 'named_go_functions': len(go), 'fuzz_targets': len(fuzz),
                          'inventory_sha256': hashlib.sha256(json.dumps([pg, go, fuzz], separators=(',', ':')).encode()).hexdigest()}

    def __call__(self, name):
        require(name in self.paths, 'candidate_source_file_missing')
        if name not in self.cache:
            raw = git_bytes(['show', self.candidate + ':' + name])
            require(len(raw) <= 2 << 20, 'candidate_source_file_limit')
            self.remaining -= len(raw)
            require(self.remaining >= 0, 'candidate_source_total_limit')
            self.cache[name] = raw
        return self.cache[name]


def discover(client, candidate):
    result = {}
    for run in client.listing('runs?head_sha=' + candidate + '&per_page=100', 'workflow_runs'):
        require(isinstance(run, dict) and run.get('head_sha') == candidate, 'api_candidate_inventory')
        if run.get('event') not in ('push', 'workflow_dispatch', 'schedule') or run.get('head_branch') != 'main':
            continue
        require(run.get('repository', {}).get('full_name') == REPOSITORY
                and run.get('head_repository', {}).get('full_name') == REPOSITORY, 'run_repository_identity')
        path = run.get('path', '').split('@')[0]
        if path == '.github/workflows/qualification-acceptance.yml':
            continue  # The verifier is not another native test profile.
        require(path.startswith('.github/workflows/') and path.removeprefix('.github/workflows/') in WORKFLOWS, 'unsupported_workflow')
        identifier = run.get('id')
        require(type(identifier) is int and 0 < identifier < 10 ** 18 and identifier not in result, 'run_inventory')
        result[identifier] = (WORKFLOWS[path.removeprefix('.github/workflows/')], run)
    return result


def artifact_metadata(artifact, candidate, run_id, maximum=2 << 20):
    require(isinstance(artifact, dict) and artifact.get('expired') is False
            and type(artifact.get('id')) is int and 0 < artifact['id'] < 10 ** 18
            and type(artifact.get('size_in_bytes')) is int and 0 < artifact['size_in_bytes'] <= maximum
            and artifact.get('workflow_run', {}).get('id') == run_id
            and artifact['workflow_run'].get('head_sha') == candidate, 'artifact_identity')
    digest = artifact.get('digest')
    require(isinstance(digest, str) and re.fullmatch('sha256:[a-f0-9]{64}', digest), 'artifact_digest_missing')
    return {'artifact_id': artifact['id'], 'reported_archive_sha256': digest.removeprefix('sha256:'),
            'archive_bytes': artifact['size_in_bytes']}


def safe_artifact(client, artifact, candidate, run_id, member):
    artifact_metadata(artifact, candidate, run_id)
    raw = client.get('artifacts/' + str(artifact['id']) + '/zip', redirect=True)
    value, digest = artifact_json(raw, artifact.get('digest'), member)
    return value, {'artifact_id': artifact['id'], 'archive_sha256': hashlib.sha256(raw).hexdigest(), 'member_sha256': digest}


# Journeys that need clients the main workflow does not install. Each tag's
# file runs in editor-clients.yml, never in the ordinary integration steps.
EDITOR_TAGS = ('vsce', 'jetbrains_ide', 'jf_agent')
EDITOR_CONSTRAINTS = [['integration && ' + tag] for tag in EDITOR_TAGS]
# What those files share is built with any of the tags and holds no test.
EDITOR_HELPERS = ['integration && (' + ' || '.join(EDITOR_TAGS) + ')']
EDITOR_CLIENTS = {arch: Counter([
    f'VSCodium 1.143.17232 c072cf642cbbadabefa22f39c58cc902a8b7427f {machine} ', 'vsce 4.1.1',
    'IntelliJ IC 2025.2.6.6 252.28539.187', 'jf version 2.121.0', 'codex-cli 0.180.0']) for arch, machine in (('amd64', 'x64'), ('arm64', 'arm64'))}


def file_tests(package, body):
    return {(package, name) for name in re.findall(r'^func\s+((?:Test|Fuzz)\w+)\s*\(', body, re.M)}


# The jobs that run the integration tests: the first plain part with the other
# suites, the other plain parts, and the parts under the race detector.
NATIVE_KINDS = ('native', 'native-part', 'native-race')


def native_file_cases(package, body):
    """Inventory the reviewed Linux build constraints without running candidate code."""
    constraints = re.findall(r'^//go:build (.+)$', body, re.M)
    if constraints == ['integration && github_oidc'] or constraints in EDITOR_CONSTRAINTS:
        # Separate workflows run these: one holds a live Actions identity,
        # the other installs the stock editors and the JFrog CLI.
        return set()
    if constraints == EDITOR_HELPERS:
        require(not file_tests(package, body), 'editor_helper_test')
        return set()
    require(constraints in ([], ['integration'], ['integration && (darwin || linux)']),
            'native_build_constraint')
    return file_tests(package, body)


def editor_file_cases(package, body):
    return file_tests(package, body) if re.findall(r'^//go:build (.+)$', body, re.M) in EDITOR_CONSTRAINTS else set()


def native_outcomes(text, source, arch, phase='integration', part=1):
    """Bind each named outcome to the make step that actually emitted it.

    The plain and race passes have a job for each part, and each job must name every
    case of its part. Every case is in one part, so the parts together name all.
    """
    excluded = []
    if '.github/workflows/ci.yml' in source.paths and b'not_native:' in source('.github/workflows/ci.yml'):
        excluded = declared_not_native(source, arch)
    cases = {(p, name) for p, name in source.native_cases if name not in excluded}
    require(cases and len(cases) + len(excluded) == len(source.native_cases)
            and len(set(excluded)) == len(excluded), 'native_exclusion_inventory')
    cases = {(p, name) for p, name in cases if integration_part(name) == part}
    return step_outcomes(text, cases, 'integration', (phase,))


def step_outcomes(text, cases, target, expected=None):
    """Require every case once in each expected make step: TARGET and TARGET-race unless named."""
    expected = expected or (target, target + '-race')
    counts = Counter(p for p, _ in cases)
    phases = {}
    phase = None
    for line in text.splitlines():
        _, _, message = line.partition(' ')
        if message.startswith('##[group]Run '):
            step = re.match(r'##\[group\]Run make (' + re.escape(target) + r'(?:-race)?)(?: |$)', message)
            phase = step[1] if step else None
            if phase:
                require(phase not in phases, 'native_step_inventory')
                phases[phase] = (set(), {})
        elif message.startswith('--- PASS: '):
            result = re.fullmatch(r'--- PASS: (\w+) \([0-9.]+s\) \[ctlplne\.dev/cratectl/internal/(\w+)\]', message)
            require(phase and result, 'native_test_result')
            key = (result[2], result[1])
            seen, _ = phases[phase]
            require(key in cases and key not in seen, 'native_case_inventory')
            seen.add(key)
        elif message.startswith('PASS ctlplne.dev/cratectl/internal/'):
            summary = re.fullmatch(r'PASS ctlplne\.dev/cratectl/internal/(\w+) \([0-9.]+s\): ([1-9][0-9]{0,5}) passed, 0 failed, 0 skipped', message)
            require(phase and summary, 'native_test_summary')
            _, totals = phases[phase]
            require(summary[1] not in totals, 'native_package_duplicate')
            totals[summary[1]] = int(summary[2])
    require(tuple(phases) == expected, 'native_step_inventory')
    for seen, totals in phases.values():
        require(seen == cases and totals == counts, 'native_case_inventory')
    return sorted(cases)


def stock_analyzers(spec, source):
    return (spec['kind'] == 'source' and spec['platform'][1] == 'Linux'
            and '.github/workflows/ci.yml' in source.paths
            and b'TestScannerSandboxRunsStockAnalyzers' in source('.github/workflows/ci.yml'))


def check_log(raw, spec, source):
    text = raw.decode('utf-8', errors='replace')
    require(not re.search(r'--- (?:FAIL|SKIP|UNFINISHED):', text), 'native_test_failure_or_skip')
    kind = spec['kind']
    if kind in NATIVE_KINDS and getattr(source, 'native_cases', None) is not None:
        native_outcomes(text, source, spec['arch'], 'integration-race' if kind == 'native-race' else 'integration', spec['part'])
    if stock_analyzers(spec, source):
        require(len(re.findall(r'(?m)^\S+ --- PASS: TestScannerSandboxRunsStockAnalyzers \([0-9.]+s\)$', text)) == 2,
                'stock_analyzer_inventory')
    if kind == 'windows':
        require(text.count('Native Windows private configuration and owned-job controls passed (15 functions,5 managed commands)') == 1,
                'windows_native_inventory')
    if kind == 'compose':
        require(text.count(f'PASS: {len(COMPOSE_CHECKS)} scoped Compose checks') == 1, 'compose_native_inventory')
    if kind == 'linux-install':
        require(text.count(f'PASS: {len(LINUX_INSTALL_CHECKS)} scoped native Linux installation checks') == 1,
                'linux_install_native_inventory')
    if kind == 'offline-media':
        require(text.count('PASS: 17 scoped imported-image runtime checks and 10 media controls') == 1,
                'offline_media_native_inventory')
    if kind == 'terraform-provider':
        require(text.count(f'PASS: {len(IAC_BASE)} native declarative repository checks') == 1
                and text.count(f'PASS: Terraform {len(IAC_CHECKS)} and OpenTofu {len(IAC_CHECKS)} scoped provider checks') == 1,
                'terraform_provider_native_inventory')
    if kind in ('cargo', 'cargo-public'):
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(CARGO_CHECKS)} scoped stock Cargo checks') == 1,
                'stock_cargo_native_inventory')
    if kind == 'cargo-public':
        require(text.count(f'PASS: {len(CARGO_PUBLIC_CHECKS)} stock Cargo public-origin checks') == 1,
                'public_cargo_native_inventory')
    if kind == 'npm-search':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(NPM_HOSTED)} stock hosted npm search checks') == 1
                and text.count(f'PASS: {len(NPM_CACHED)} stock cached npm search checks') == 1, 'npm_search_native_inventory')
    if kind == 'python-search':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(PYTHON_HOSTED)} stock hosted Python search checks') == 1
                and text.count(f'PASS: {len(PYTHON_CACHED)} stock cached Python search checks') == 1, 'python_search_native_inventory')
    if kind == 'oci-catalog':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(OCI_CATALOG_CHECKS)} stock ORAS repository catalog checks') == 1,
                'oci_catalog_native_inventory')
        if oci_cached_selected(source):
            require(text.count(f'PASS: {len(OCI_CACHED_CHECKS)} stock ORAS cached repository catalog checks') == 1
                    and text.count(f'PASS: {len(OCI_GROUP_CHECKS)} stock ORAS ordered group catalog checks') == 1,
                    'oci_catalog_cached_inventory')
    if kind == 'maven-index':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(MAVEN_INDEX_CHECKS)} stock Apache Maven Indexer checks') == 1,
                'maven_index_native_inventory')
        if maven_cached_selected(source):
            require(text.count(f'PASS: {len(MAVEN_CACHED_CHECKS)} stock Apache cached Maven index checks') == 1
                    and text.count(f'PASS: {len(MAVEN_GROUP_CHECKS)} stock Apache ordered Maven index checks') == 1,
                    'maven_index_cached_inventory')
    if kind == 'nuget-proxy':
        combined = nuget_combined_selected(source)
        checks = NUGET_COMBINED_CHECKS if combined else NUGET_PROXY_CHECKS
        scope = 'flat-container, ordered group and service-index' if combined else 'flat-container proxy'
        require(text.count(f'PASS: {len(checks)} stock NuGet {scope} checks') == 1, 'nuget_proxy_native_inventory')
    if kind == 'nuget-public':
        require(text.count(f'PASS: {len(NUGET_PUBLIC_CHECKS)} stock NuGet public-origin lockfile checks') == 1,
                'nuget_public_native_inventory')
    if kind == 'debian-apt':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(DEBIAN_APT_CHECKS)} stock signed Debian APT checks') == 1,
                'debian_apt_native_inventory')
        if debian_suite_selected(source):
            require(text.count(f'PASS: {len(DEBIAN_SUITE_CHECKS)} stock signed Debian named-suite checks') == 1,
                    'debian_apt_suite_native_inventory')
    if kind == 'composer-hosted':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(COMPOSER_HOSTED_CHECKS)} stock Composer hosted ZIP checks') == 1,
                'composer_hosted_native_inventory')
        if composer_group_selected(source):
            require(text.count(f'PASS: {len(COMPOSER_GROUP_CHECKS)} stock Composer ordered group checks') == 1,
                    'composer_group_native_inventory')
        if composer_versions_selected(source):
            require(text.count(f'PASS: {len(COMPOSER_VERSION_CHECKS)} stock Composer development and prerelease checks') == 1,
                    'composer_version_native_inventory')
        if composer_proxy_selected(source):
            require(text.count(f'PASS: {len(COMPOSER_PROXY_CHECKS)} stock Composer checksum-bound proxy checks') == 1,
                    'composer_proxy_native_inventory')
        if composer_search_selected(source):
            require(text.count(f'PASS: {len(COMPOSER_SEARCH_CHECKS)} stock Composer hosted discovery checks') == 1,
                    'composer_discovery_native_inventory')
        if composer_lifecycle_selected(source):
            require(text.count(f'PASS: {len(COMPOSER_LIFECYCLE_CHECKS)} stock Composer retained lifecycle checks') == 1,
                    'composer_lifecycle_native_inventory')
    if kind == 'conda-hosted':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(CONDA_HOSTED_CHECKS)} stock micromamba hosted Conda checks') == 1,
                'conda_hosted_native_inventory')
        grouped, modern, modern_group = conda_selected_scopes(source)
        if grouped:
            require(text.count(f'PASS: {len(CONDA_GROUP_CHECKS)} stock micromamba ordered Conda group checks') == 1,
                    'conda_ordered_group_inventory')
        if modern:
            require(text.count(f'PASS: {len(CONDA_MODERN_CHECKS)} stock micromamba modern Conda checks') == 1,
                    'conda_modern_inventory')
        if modern_group:
            require(text.count(f'PASS: {len(CONDA_MODERN_GROUP_CHECKS)} stock micromamba modern Conda group checks') == 1,
                    'conda_modern_group_inventory')
    if kind == 'conda-proxy':
        require(text.count('PASS: bounded Conda proxy native report proves both exact tests in normal and race phases') == 1,
                'conda_proxy_native_inventory')
    if kind == 'cran-hosted':
        require(text.count(f'PASS: {len(IAC_BASE) - 1} native declarative repository checks') == 1
                and text.count(f'PASS: {len(CRAN_HOSTED_CHECKS)} stock R hosted CRAN source checks') == 1,
                'cran_hosted_native_inventory')
        installed, history, grouped, proxied = cran_selected_scopes(source)
        if installed:
            require(text.count(f'PASS: {len(CRAN_INSTALL_CHECKS)} stock R inert archive installation checks') == 1,
                    'cran_hosted_install_inventory')
        if history:
            require(text.count(f'PASS: {len(CRAN_HISTORY_CHECKS)} stock R historical source archive checks') == 1,
                    'cran_hosted_history_inventory')
        if grouped:
            require(text.count(f'PASS: {len(CRAN_GROUP_CHECKS)} stock R ordered CRAN group checks') == 1,
                    'cran_ordered_group_inventory')
        if proxied:
            require(text.count(f'PASS: {len(CRAN_PROXY_CHECKS)} stock R checksum-bound CRAN proxy checks') == 1,
                    'cran_checksum_proxy_inventory')
    if kind == 'ci-identity':
        # The one live identity journey passed, and nothing else ran.
        require(text.count('--- PASS: TestWorkloadIdentityExchangeWithALiveGitHubActionsToken (') == 1
                and len(re.findall(r'--- (?:PASS|FAIL|SKIP|UNFINISHED): ', text)) == 1
                and len(re.findall(r'PASS ctlplne\.dev/cratectl/internal/server \([0-9.]+s\): 1 passed, 0 failed, 0 skipped', text)) == 1,
                'ci_identity_live_exchange')
    if kind == 'editors':
        # Every tagged journey passed in both steps, and nothing else ran,
        # with the reviewed release of each stock client.
        require(source.editor_cases, 'editor_client_inventory')
        step_outcomes(text, source.editor_cases, 'editor-clients')
        clients = re.findall(r'(?m)^\S+ PASS: ((?:VSCodium|vsce|IntelliJ|jf version|codex-cli) .+)$', text)
        require(Counter(clients) == EDITOR_CLIENTS[spec['arch']], 'editor_client_release')
    if kind == 'console-engines':
        # The whole console suite passed once in each engine. The main
        # workflow runs it in Chromium on amd64.
        engines = [' in firefox', ' in webkit'] + ([''] if spec['arch'] == 'arm64' else [])
        runs = re.findall(r'(?m)^\S+ ([A-Z]+): (\d+) assertions; real operator console( in [a-z]+)?; ', text)
        require(runs == [('PASSED', str(CONSOLE_CHECKS), engine) for engine in engines], 'console_engine_inventory')
    if kind == 'linux-service':
        # The whole journey passed once, and the check inventory is exact.
        names = [json.loads(name) for name in re.findall(r'(?m)^\S+   ("(?:[^"\\]|\\.)*"),?$', text)]
        require(len(names) == len(set(names)) == SERVICE_CHECKS
                and len(re.findall(r'(?m)^\S+ PASS: ' + str(SERVICE_CHECKS) + ' checks of cratectl as systemd services$', text)) == 1,
                'linux_service_inventory')
    if kind == 'assurance':
        # Both Linux archives scanned clean beside a positive control, and
        # their provenance verified while altered archives were refused.
        require(len(re.findall(r'(?m)^\S+ \{"archives": 2, "findings": 0, "provenance_verified": true\}$', text)) == 1
                and len(re.findall(r'(?m)^\S+ PASS: candidate scan clean with positive control; provenance attested and verified; tampered archives refused$', text)) == 1
                and not re.search(r'(?m)^\S+ finding ', text), 'candidate_assurance_result')
        # The images of the evaluation, the chart and the offline media.
        require(len(re.findall(r'(?m)^\S+ PASS: cratectl images for linux/amd64 and linux/arm64 have no fixable high or critical vulnerability and no secret; the PostgreSQL image is reported$', text)) == 1
                and not re.search(r'(?m)^\S+ image finding: ', text), 'candidate_image_result')
    if kind == 'cocoapods-macos':
        # The macOS workflow reports three invocations and the installation.
        # Require every Xcode and SwiftPM subtest, including both sides of the
        # daemon restart.
        names = source.cocoapods
        require(names and all(text.count('--- PASS: ' + name + ' (') == 1 for name in names),
                'cocoapods_macos_native_inventory')
        expected = Counter()
        for test, routes in [('TestSwiftSurviveDaemonRestartAndInterruptedPublication', ('hosted', 'group-before', 'group-after')),
                             ('TestSwiftProxyWithStockSwiftPMVerifiesReleasesAcrossPolicyAndOutage', ('proxy',))]:
            expected[test] += 1
            for client in ('SwiftPM', 'Xcode'):
                for route in routes:
                    expected[f'{test}/{client}-{route}'] += 1
        actual = re.findall(r'(?m)^\S+ --- PASS: (TestSwift\S+) \([0-9.]+s\)$', text)
        totals = re.findall(r'(?m)^\S+ PASS: (\d+) tests, 0 failures, 0 skips$', text)
        require(Counter(actual) == expected and totals == [str(len(names)), '2', str(len(MACOS_JOURNEYS))], 'swift_macos_registry_inventory')
        require(all(text.count('--- PASS: ' + name + ' (') == 1 for name in MACOS_JOURNEYS)
                and len(re.findall(r'(?m)^\S+ PASSED: ' + str(NATIVE_COUNTS['installation']) + r' assertions; blank native install with trusted TLS$', text)) == 1,
                'macos_client_inventory')
    if kind in NATIVE_KINDS and 'scripts/ci/bootstrap_linux.sh' in source.paths:
        machine = {'amd64': 'x86_64', 'arm64': 'aarch64'}[spec['arch']]
        versions = re.findall(r'(?m)^\S+ PASS: Swift (.+)$', text)
        require(versions == [f'6.4.3 (swift-6.4.3-RELEASE) on {machine}-unknown-linux-gnu'], 'swift_linux_release')
    if kind in (*NATIVE_KINDS, 'go'):
        # Each package has tests in every part and passes once in each job;
        # the Go module job runs both passes itself. From
        # e6ab856 the native integration targets summarize each package through
        # scripts/ci/go_test_outcomes.py instead of go test's ok line; a log
        # proves one form exactly, and a mix or a missing pass refuses.
        packages = ('server', 'store') + (('conformance',) if kind != 'go' else ())
        passes = [2 if kind == 'go' else 1] * len(packages)
        legacy = [len(re.findall(r'\bok\s+ctlplne\.dev/cratectl/internal/' + p + r'\s', text)) for p in packages]
        summarized = [len(re.findall(r'(?m)\bPASS ctlplne\.dev/cratectl/internal/' + p + r' \([0-9.]+s\): [1-9][0-9]{0,5} passed, 0 failed, 0 skipped$', text))
                      for p in packages]
        require(legacy == passes and not any(summarized) or summarized == passes and not any(legacy),
                'native_package_success_inventory')
    if kind == 'fuzz':
        count = source.inventory['fuzz_targets']
        system = 'Darwin' if spec['platform'][1] == 'macOS' else 'Linux'
        machine = {'amd64': 'x86_64', 'arm64': 'aarch64', 'darwin-arm64': 'arm64'}[spec['arch']]
        require('PASS: ' + str(count) + ' bounded native Go fuzz targets' in text
                and 'Native ' + system + ' ' + machine + ': ' + str(count) + ' Go fuzz targets, 5 seconds each' in text, 'native_fuzz_inventory')
    needs_ports = kind in (*NATIVE_KINDS, 'go', 'gradle', 'ivy', 'sbt', 'oci', 'upgrades', 'producer') or kind.startswith('browser-')
    if needs_ports and 'scripts/ci/prepare_owned_ports.py' in source.paths:
        observations = []
        for line in text.splitlines():
            if '"profile": "cratectl-owned-ci-ports-v1"' in line:
                require(len(line) < 16384 and '{' in line, 'kernel_observation_limit')
                observations.append(strict_json(line[line.index('{'):].encode()))
        require(len(observations) == 1, 'kernel_observation_inventory')
        proof = observations[0]
        require(proof.get('source_sha256') == hashlib.sha256(source('scripts/ci/prepare_owned_ports.py')).hexdigest()
                and proof.get('owned_ports') == [35432, 38443]
                and proof.get('machine') == ('x86_64' if spec['arch'] == 'amd64' else 'aarch64')
                and proof.get('kernel_controls') == [
                    {'mode': 'unreserved', 'automatic_uses_owned_port': True, 'explicit_bind_succeeds': False},
                    {'mode': 'reserved', 'automatic_uses_owned_port': False, 'explicit_bind_succeeds': True}], 'kernel_observation_identity')


def validate_portable_pairs(portable, runners):
    for key, roles in portable.items():
        require(set(roles) == {'producer', 'consumer'}, 'portable_pair_missing')
        a, b = roles['producer'], roles['consumer']
        require(a['profile'] == b['profile'] == key[0]
                and a['source_run_id'] == b['source_run_id'] == str(key[1]), 'portable_pair_identity')
        fields = ['profile', 'fixture_sha256', 'public_key_sha256', 'source_runner_sha256', 'source_run_id',
                  'source_arch', 'fixture_source_sha256', 'script_sha256', 'files_sha256']
        if key[0] == 'hosted-common-export-cross-runner-v1':
            fields += ['capsule_source_sha256', 'graph_fixture_source_sha256', 'native_helper_sha256',
                       'process_helper_sha256', 'decoder_sha256', 'explicit_roots', 'automatic_closure', 'destination_admission']
        if key[0] == 'hosted-requirement-export-cross-runner-v1':
            fields += ['capsule_source_sha256', 'graph_fixture_source_sha256', 'native_helper_sha256',
                       'probe_helper_sha256', 'process_helper_sha256', 'decoder_sha256', 'reader_source_sha256',
                       'examined_sources', 'selected_roots', 'automatic_closure', 'checksum_authority', 'destination_admission']
        require(all(a[field] == b[field] for field in fields), 'portable_pair_identity')
        require(b['network_isolated'] is True and b['source_runner_sha256'] != b['destination_runner_sha256']
                and runners[key]['producer'] != runners[key]['consumer'], 'portable_pair_isolation')


def accept(client, source, expected_ids):
    require(isinstance(expected_ids, list) and 0 < len(expected_ids) <= 32
            and all(type(n) is int and 0 < n < 10 ** 18 for n in expected_ids)
            and len(set(expected_ids)) == len(expected_ids), 'expected_run_inventory')
    runs = discover(client, source.candidate)
    require(set(runs) == set(expected_ids) and any(f == 'main' for f, _ in runs.values()), 'observed_run_inventory_differs')
    accepted, unselected, portable, portable_runners, transfers = [], [], {}, {}, []
    total_jobs = 0
    for run_id in sorted(runs):
        family, run = runs[run_id]
        require(type(run.get('run_attempt')) is int and run['run_attempt'] == 1 and run.get('status') == 'completed'
                and run.get('conclusion') == 'success', 'run_not_accepted')
        jobs = client.listing('runs/' + str(run_id) + '/jobs?per_page=100', 'jobs')
        artifacts = client.listing('runs/' + str(run_id) + '/artifacts?per_page=100', 'artifacts')
        total_jobs += len(jobs)
        require(total_jobs <= 100 and jobs, 'campaign_job_limit')
        names = [j.get('name') for j in jobs if isinstance(j, dict)]
        require(len(names) == len(jobs) and len(set(names)) == len(names), 'job_inventory')
        require(all(type(j.get('id')) is int and 0 < j['id'] < 10 ** 18 and j.get('run_id') == run_id
                    and j.get('head_sha') == source.candidate and j.get('head_branch') == 'main' for j in jobs), 'job_source_inventory')
        by_artifact = {a.get('name'): a for a in artifacts if isinstance(a, dict)}
        require(len(by_artifact) == len(artifacts), 'artifact_inventory')
        if family == 'portable':
            capsule = by_artifact.get('cratectl-owned-go-export-fixture')
            # Native producer/consumer jobs independently verify all capsule
            # members. Preserve its API identity without downloading/executing it.
            transfers.append({'run_id': run_id, **artifact_metadata(capsule, source.candidate, run_id, 26 << 20)})
            if 'scripts/conformance_go_common_export_portable.py' in source.paths:
                common = by_artifact.get('cratectl-owned-go-common-export-fixture')
                transfers.append({'run_id': run_id, 'profile': 'hosted-common-export-cross-runner-v1',
                                  **artifact_metadata(common, source.candidate, run_id, 2 << 20)})
            if 'scripts/conformance_go_requirement_export_portable.py' in source.paths:
                requirement = by_artifact.get('cratectl-owned-go-requirement-export-fixture')
                transfers.append({'run_id': run_id, 'profile': 'hosted-requirement-export-cross-runner-v1',
                                  **artifact_metadata(requirement, source.candidate, run_id, 2 << 20)})
        specs = job_contracts(family, getattr(source, 'schema', 17),
                             requirement_portability='scripts/conformance_go_requirement_export_portable.py' in source.paths)
        runtime = True
        used = set()
        if family == 'main':
            require('ci-selection' in by_artifact, 'selection_artifact_missing')
            selection, _ = safe_artifact(client, by_artifact['ci-selection'], source.candidate, run_id, 'ci-selection.json')
            require(isinstance(selection, dict) and type(selection.get('schema')) is int and selection['schema'] == 1
                    and selection.get('candidate') == source.candidate and type(selection.get('runtime')) is bool, 'selection_identity')
            runtime = selection['runtime']
            used.add('ci-selection')
            if not runtime:
                specs = {n: v for n, v in specs.items() if v['kind'] in ('selection', 'security')}
                skipped = [j for j in jobs if j['name'] not in specs]
                require(all(j.get('status') == 'completed' and j.get('conclusion') == 'skipped' for j in skipped), 'documentation_runtime_not_skipped')
                unselected.append({'run_id': run_id, 'scope': 'runtime', 'jobs': len(skipped)})
                jobs = [j for j in jobs if j['name'] in specs]
                names = [j['name'] for j in jobs]
        if family == 'browser' and run['event'] == 'workflow_dispatch':
            require(len(names) == 1 and set(names) <= set(specs), 'focused_browser_selection')
            specs = {name: specs[name] for name in names}
        require(set(names) == set(specs), 'job_inventory_differs')
        for job in jobs:
            spec = specs[job['name']]
            require(job.get('run_id') == run_id and job.get('head_sha') == source.candidate
                    and type(job.get('id')) is int and 0 < job['id'] < 10 ** 18
                    and job.get('head_branch') == 'main' and job.get('status') == 'completed'
                    and job.get('conclusion') == 'success' and job.get('labels') == [spec['platform'][0]], 'job_native_identity')
            steps = job.get('steps')
            require(isinstance(steps, list) and len(steps) <= 100
                    and not any(s.get('conclusion') in ('failure', 'cancelled', 'timed_out') for s in steps), 'job_step_failure')
            required = spec['required']
            if stock_analyzers(spec, source):
                required = [*required, 'Fetch pinned scanner sandbox analyzers', 'Scanner sandbox runs stock analyzers under Landlock']
            for name in required:
                matches = [s for s in steps if s.get('name') == name]
                require(len(matches) == 1 and matches[0].get('status') == 'completed' and matches[0].get('conclusion') == 'success', 'required_step_not_passed')
            if spec['kind'] == 'native' and spec['arch'] == 'arm64':
                browser = [s for s in steps if s.get('name') == 'Chromium console workflows and accessibility']
                require(len(browser) == 1 and browser[0].get('status') == 'completed' and browser[0].get('conclusion') == 'skipped', 'arm_browser_selection')
            raw_log = client.get('jobs/' + str(job['id']) + '/logs', maximum=LOG_BYTES, redirect=True)
            check_log(raw_log, spec, source)
            item = {'family': family, 'run_id': run_id, 'job_id': job['id'], 'name': job['name'],
                    'platform': list(spec['platform']), 'log_bytes': len(raw_log), 'log_sha256': hashlib.sha256(raw_log).hexdigest()}
            if spec['kind'] == 'native' and spec['arch'] == 'arm64':
                item['unselected'] = ['chromium']
            artifact_name = spec['artifact']
            if artifact_name and spec['kind'] != 'selection':
                require(artifact_name in by_artifact, 'required_artifact_missing')
                used.add(artifact_name)
                member = {'library': 'nuget-version-summary.json', 'strict': 'ci-go-checksum-client-summary.json',
                          'windows': 'ci-windows-cli-summary.json', 'compose': 'ci-compose-evaluation.json',
                          'linux-install': 'ci-linux-install.json',
                          'offline-media': 'ci-offline-media.json',
                          'terraform-provider': 'ci-terraform-provider.json',
                          'cargo': 'ci-cargo.json', 'cargo-public': 'ci-cargo-public.json',
                          'npm-search': 'ci-npm-search.json',
                          'python-search': 'ci-python-search.json',
                          'oci-catalog': 'ci-oci-catalog.json', 'maven-index': 'ci-maven-index.json',
                          'nuget-proxy': 'ci-nuget-proxy.json', 'nuget-public': 'ci-nuget-public.json',
                          'debian-apt': 'ci-debian-apt.json', 'composer-hosted': 'ci-composer-hosted.json',
                          'conda-hosted': 'ci-conda-hosted.json', 'cran-hosted': 'ci-cran-hosted.json',
                          'conda-proxy': 'ci-conda-proxy.json'}.get(spec['kind'], 'ci-evidence-summary.json')
                report, reference = safe_artifact(client, by_artifact[artifact_name], source.candidate, run_id, member)
                if spec['kind'] in ('library', 'strict', 'windows', 'compose', 'linux-install', 'offline-media', 'terraform-provider',
                                    'cargo', 'cargo-public', 'npm-search', 'python-search', 'oci-catalog', 'maven-index',
                                    'nuget-proxy', 'nuget-public', 'debian-apt', 'composer-hosted', 'conda-hosted', 'cran-hosted', 'conda-proxy'):
                    counts = validate_custom(report, source.candidate, run_id, spec, source)
                else:
                    counts, contract = validate_summary(report, source.candidate, run_id, spec, source.baselines, source)
                    if contract is not None:
                        require(isinstance(job.get('runner_name'), str) and type(job.get('runner_id')) is int and job['runner_id'] > 0, 'portable_runner_metadata')
                        contracts = contract if isinstance(contract, list) else [contract]
                        for item_contract in contracts:
                            key = 'source_runner_sha256' if item_contract['role'] == 'producer' else 'destination_runner_sha256'
                            require(item_contract[key] == hashlib.sha256(job['runner_name'].encode()).hexdigest(), 'portable_runner_identity')
                            pair = (item_contract['profile'], run_id)
                            portable.setdefault(pair, {})[item_contract['role']] = item_contract
                            portable_runners.setdefault(pair, {})[item_contract['role']] = job['runner_id']
                item.update(artifact=reference, report_counts=counts)
            accepted.append(item)
        require({name for name in by_artifact if isinstance(name, str) and (name.startswith('ci-summary-') or name == 'ci-selection')} == used, 'unexpected_safe_artifact')
    validate_portable_pairs(portable, portable_runners)
    require(discover(client, source.candidate) == runs, 'campaign_snapshot_changed')
    families = {f for f, _ in runs.values()}
    return {'schema': 1, 'profile': 'cratectl-ci-campaign-v1', 'status': 'passed',
            'candidate': source.candidate, 'verifier': source.verifier, 'source_schema': getattr(source, 'schema', None), 'run_ids': sorted(runs),
            'jobs': accepted, 'unselected_runtime': unselected,
            'portable_transfer_artifacts': transfers,
            'unselected_workflows': sorted(set(WORKFLOWS.values()) - families),
            'source_inventory': source.inventory, 'compatible_source_contracts': source.compatibility,
            'goal_complete': False, 'broad_readiness': False,
            'limits': ['Only the exact observed run inventory and required job/report contracts are accepted. Newly dispatched runs require another verdict.',
                       'Unselected and skipped lanes are not passes; original failures and independently reviewed native records retain their scope.',
                       'This is not full450capabilities/41families/laterGOAL readiness, security, packaging or release approval.']}


def main():
    os.umask(0o077)
    candidate = os.environ.get('CRATECTL_CAMPAIGN_CANDIDATE', '')
    failure = {'schema': 1, 'profile': 'cratectl-ci-campaign-v1', 'status': 'not_accepted',
               'candidate': candidate if SHA.fullmatch(candidate) else None, 'goal_complete': False, 'broad_readiness': False}
    result = dict(failure)
    try:
        require(os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
                and os.environ.get('GITHUB_REF') == 'refs/heads/main'
                and os.environ.get('GITHUB_REPOSITORY') == REPOSITORY
                and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
                and os.environ.get('GITHUB_ACTIONS') == 'true'
                and os.environ.get('RUNNER_OS') == 'Linux' and os.environ.get('RUNNER_ARCH') == 'X64'
                and os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'dispatch_context')
        identifiers = os.environ.get('CRATECTL_CAMPAIGN_RUN_IDS', '')
        require(len(identifiers) <= 4096, 'expected_run_inventory')
        source = Source(candidate)
        require(source.verifier == os.environ.get('GITHUB_SHA'), 'verifier_dispatch_identity')
        result = accept(GitHubEvidenceClient(os.environ.get('GH_TOKEN')), source, strict_json(identifiers.encode()))
        run_id = os.environ.get('GITHUB_RUN_ID', '')
        require(re.fullmatch('[1-9][0-9]{0,19}', run_id), 'verifier_run_identity')
        result['verifier_run_id'] = run_id
    except Exception as exc:
        code = str(exc) if isinstance(exc, EvidenceError) else 'campaign_verification_failed'
        result = {**failure, 'category': code if re.fullmatch('[a-z_]{1,80}', code) else 'campaign_verification_failed'}
    destination = ROOT / '.cache/ci-campaign-verdict.json'
    destination.parent.mkdir(exist_ok=True)
    pending = destination.with_suffix('.pending')
    with pending.open('xb') as output:
        output.write((json.dumps(result, indent=2) + '\n').encode())
        output.flush()
        os.fsync(output.fileno())
    os.link(pending, destination)  # Existing receipts are preserved.
    pending.unlink()
    print('Campaign verdict: ' + result['status'])
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
