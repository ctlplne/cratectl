#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check existing safe reports; return only constructed counts and hashes."""
import ast
import hashlib
import json
import re

from campaign_transport import require
from maven_evidence import safe_maven_cache_contract
from gradle_evidence import safe_gradle_contract
from ivy_evidence import safe_ivy_contract
from sbt_evidence import safe_sbt_contract
from go_module_evidence import safe_go_module_contract
from journal_evidence import safe_journal_checkpoint_contract
from go_export_portability_evidence import safe_go_export_portability_contract
from go_common_export_portability_evidence import safe_go_common_export_portability_contract
from go_requirement_export_portability_evidence import safe_go_requirement_export_portability_contract
from windows_cli_evidence import safe_windows_cli_contract
from compose_evidence import CHECKS as COMPOSE_CHECKS, safe_compose_contract
from linux_install_evidence import CHECKS as LINUX_INSTALL_CHECKS, validate as validate_linux_install
from offline_media_evidence import CHECKS as OFFLINE_CHECKS, PHASES as OFFLINE_PHASES, validate as validate_offline_media
from terraform_provider_evidence import BASE_CHECKS as IAC_BASE, CLIENT_CHECKS as IAC_CHECKS, CLIENTS as IAC_CLIENTS, validate as validate_provider
from cargo_evidence import CHECKS as CARGO_CHECKS, validate as validate_cargo
from cargo_public_evidence import CHECKS as CARGO_PUBLIC_CHECKS, validate as validate_cargo_public
from composer_hosted_evidence import (CHECKS as COMPOSER_HOSTED_CHECKS, GROUP_CHECKS as COMPOSER_GROUP_CHECKS,
                                      GROUP_PROFILE as COMPOSER_GROUP_PROFILE, PROFILE as COMPOSER_HOSTED_PROFILE,
                                      PROXY_CHECKS as COMPOSER_PROXY_CHECKS, PROXY_PROFILE as COMPOSER_PROXY_PROFILE,
                                      SEARCH_CHECKS as COMPOSER_SEARCH_CHECKS, SEARCH_PROFILE as COMPOSER_SEARCH_PROFILE,
                                      LIFECYCLE_CHECKS as COMPOSER_LIFECYCLE_CHECKS, LIFECYCLE_PROFILE as COMPOSER_LIFECYCLE_PROFILE,
                                      VERSION_CHECKS as COMPOSER_VERSION_CHECKS, VERSIONS_PROFILE as COMPOSER_VERSIONS_PROFILE,
                                      group_selected as composer_group_selected, proxy_selected as composer_proxy_selected,
                                      search_selected as composer_search_selected,
                                      lifecycle_selected as composer_lifecycle_selected,
                                      versions_selected as composer_versions_selected,
                                      validate as validate_composer_hosted)
from conda_hosted_evidence import (CHECKS as CONDA_HOSTED_CHECKS, GROUP_CHECKS as CONDA_GROUP_CHECKS,
                                  MODERN_CHECKS as CONDA_MODERN_CHECKS, MODERN_GROUP_CHECKS as CONDA_MODERN_GROUP_CHECKS,
                                  PROFILES as CONDA_PROFILES,
                                  selected_scopes as conda_selected_scopes, validate as validate_conda_hosted)
from conda_proxy_evidence import TESTS as CONDA_PROXY_TESTS, validate as validate_conda_proxy
from cran_hosted_evidence import (CHECKS as CRAN_HOSTED_CHECKS, PROFILES as CRAN_PROFILES,
                                 INSTALL_CHECKS as CRAN_INSTALL_CHECKS, HISTORY_CHECKS as CRAN_HISTORY_CHECKS,
                                 GROUP_CHECKS as CRAN_GROUP_CHECKS, PROXY_CHECKS as CRAN_PROXY_CHECKS,
                                 selected_scopes as cran_selected_scopes, validate as validate_cran_hosted)
from debian_apt_evidence import (APT_CHECKS as DEBIAN_APT_CHECKS, APT_SUITE_CHECKS as DEBIAN_SUITE_CHECKS,
                                 PROFILE as DEBIAN_FLAT_PROFILE, SUITE_PROFILE as DEBIAN_SUITE_PROFILE,
                                 suite_selected as debian_suite_selected, validate as validate_debian_apt)
from npm_search_evidence import HOSTED_CHECKS as NPM_HOSTED, CACHED_CHECKS as NPM_CACHED, validate as validate_npm_search
from python_search_evidence import HOSTED_CHECKS as PYTHON_HOSTED, CACHED_CHECKS as PYTHON_CACHED, validate as validate_python_search
from oci_repository_catalog_evidence import (CACHED_CHECKS as OCI_CACHED_CHECKS, CACHED_PROFILE as OCI_CACHED_PROFILE,
                                             CATALOG_CHECKS as OCI_CATALOG_CHECKS, GROUP_CHECKS as OCI_GROUP_CHECKS,
                                             HOSTED_PROFILE as OCI_HOSTED_PROFILE, cached_selected as oci_cached_selected,
                                             validate as validate_oci_catalog)
from maven_index_evidence import (CACHED_CHECKS as MAVEN_CACHED_CHECKS, CACHED_PROFILE as MAVEN_CACHED_PROFILE,
                                  GROUP_CHECKS as MAVEN_GROUP_CHECKS, MAVEN_INDEX_CHECKS, PROFILE as MAVEN_HOSTED_PROFILE,
                                  cached_selected as maven_cached_selected, validate as validate_maven_index)
from nuget_proxy_evidence import (CHECKS as NUGET_PROXY_CHECKS, COMBINED_CHECKS as NUGET_COMBINED_CHECKS,
                                  COMBINED_PROFILE as NUGET_COMBINED_PROFILE, PROFILE as NUGET_PROXY_PROFILE,
                                  combined_selected as nuget_combined_selected, validate as validate_nuget_proxy)
from nuget_public_evidence import CHECKS as NUGET_PUBLIC_CHECKS, validate as validate_nuget_public

CONTRACTS = {'maven_cache_contract': safe_maven_cache_contract, 'gradle_contract': safe_gradle_contract,
             'ivy_contract': safe_ivy_contract, 'sbt_contract': safe_sbt_contract,
             'go_module_contract': safe_go_module_contract, 'journal_checkpoint_contract': safe_journal_checkpoint_contract,
             'go_export_portability_contract': safe_go_export_portability_contract,
             'go_common_export_portability_contract': safe_go_common_export_portability_contract,
             'go_requirement_export_portability_contract': safe_go_requirement_export_portability_contract}
# The console's assertion count when CI runs it with --require-clean-build.
# A console change updates this reviewed count; retained historical reports,
# checked without a candidate source, keep their original 151. The browser
# proofs of the console work of 2026-12-15 to 2026-12-18 add 15 checks and
# drop 2 (183 before). Retired Go exports add one presentation check and
# four checks against the live registry (196 before). The private gallery
# proofs add 4 for JetBrains, 3 for VSIX and 3 for Agent Plugins. Ending
# sign-in sessions adds one (f58e73f9).
CONSOLE_CHECKS = 213
# scripts/conformance_service.py: 13 checks, and 5 for each of the two services.
SERVICE_CHECKS = 23
BROWSER_TEST = re.compile(rb'^test\(', re.M)


def browser_tests(source):
    """Count the candidate's own top-level Playwright tests without running them."""
    paths = sorted(p for p in getattr(source, 'paths', ()) if p.startswith('web/tests/') and p.endswith('.spec.mjs'))
    require(0 < len(paths) <= 64, 'browser_test_inventory')
    count = sum(len(BROWSER_TEST.findall(source(path))) for path in paths)
    require(0 < count <= 128, 'browser_test_inventory')
    return count


# Results scripts/test_secret_rules.py reports: each synthetic case scanned
# as a directory and as Git history.
SECRET_RULE_CASES = 342
NATIVE_COUNTS = {'conformance': 683, 'hold-matters': 31, 'installation': 30,
                 'inventory': 67, 'jobs': 71, 'leases': 63, 'native-lifecycle': 335, 'sweeps': 80}
# The stock-client conformance count when CI runs it for a candidate. A
# conformance change updates this reviewed count; retained historical
# reports, checked without a candidate source, keep their original 683.
# e62beff's npm and PyPI checks for first-request quarantine (ADR 0173,
# DEFECT.0209) add three.
CONFORMANCE_CHECKS = 686
HASH = re.compile('[a-f0-9]{64}')
NOT_NATIVE_DECLARATION = re.compile(rb"^ +- arch: (amd64|arm64)\n +runner: [a-z0-9.-]+\n +not_native: '([^'\n]{0,4096})'$", re.M)
BASE_FIELDS = {'report', 'raw_report_sha256', 'status', 'checks', 'cases', 'source_dirty', 'build_source_matches_candidate'}
EXTRA_FIELDS = {'artifacts', 'browser', 'workflow', 'client_versions', 'client_binary_sha256', 'client_packages',
                'fixture_sha256', 'phase', 'subjects', 'baseline_version', 'expected_schema', 'baselines',
                'nuget_sdk_version', 'nuget_dotnet_sha256', 'nuget_fixture_sha256', 'nuget_protocol_probe_sha256',
                'nuget_protocol_library_sha256', 'nuget_protocol_library_version', 'nuget_metadata_contract',
                'nuget_metadata_diagnostics', 'command_failure_kind', 'command_diagnostics', *CONTRACTS}


def hash_value(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def identity(report, candidate, run_id, spec):
    require(isinstance(report, dict) and report.get('candidate') == candidate
            and str(report.get('run_id')) == str(run_id), 'report_source_identity')
    _, os_name, arch = spec['platform']
    observed_os = {'Darwin': 'macOS'}.get(report.get('runner_os'), report.get('runner_os'))
    observed_arch = {'amd64': 'X64', 'arm64': 'ARM64', 'x86_64': 'X64', 'aarch64': 'ARM64'}.get(report.get('runner_arch'), report.get('runner_arch'))
    require(observed_os == os_name and observed_arch == arch, 'report_native_identity')


def go_deterministic_bindings(raw):
    """Read literal fixture inputs with AST; never execute the candidate script."""
    constants, fixtures = {}, None
    for node in ast.parse(raw).body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if name in ('INSTANT', 'MODULE', 'DEPENDENCY'):
            require(isinstance(node.value, ast.Constant) and isinstance(node.value.value, str), 'go_literal_fixture')
            constants[name] = node.value.value
        elif name == 'fixtures':
            fixtures = node.value
    require(set(constants) == {'INSTANT', 'MODULE', 'DEPENDENCY'} and isinstance(fixtures, ast.Dict)
            and len(fixtures.keys) == 8, 'go_literal_fixture')

    def literal(node):
        if isinstance(node, ast.Name):
            require(node.id in constants, 'go_literal_fixture')
            return constants[node.id]
        require(isinstance(node, ast.Constant) and isinstance(node.value, str), 'go_literal_fixture')
        return node.value

    result = {}
    for key, value in zip(fixtures.keys, fixtures.values):
        label = literal(key)
        require(isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == 'fixture'
                and not value.keywords and len(value.args) in (3, 4), 'go_literal_fixture')
        values = [literal(n) for n in value.args]
        module, version = values[:2]
        dependency = values[3] if len(values) == 4 else None
        mod = ('module ' + module + '\n\ngo 1.26.0\n' + ('require ' + dependency + ' v1.0.0\n' if dependency else '')).encode()
        info = json.dumps({'Version': version, 'Time': constants['INSTANT']}, separators=(',', ':')).encode()
        for kind, data in [('mod', mod), ('info', info)]:
            result[label + '_' + kind] = hashlib.sha256(data).hexdigest()
    require(len(result) == 16, 'go_literal_fixture')
    return result


def validate_custom(report, candidate, run_id, spec, source):
    identity(report, candidate, run_id, spec)
    if spec['kind'] == 'windows':
        try:
            require(safe_windows_cli_contract(report) == report, 'windows_report_contract')
        except (ValueError, TypeError, KeyError):
            require(False, 'windows_report_contract')
        require(all(digest == hashlib.sha256(source(path)).hexdigest()
                    for path, digest in report['source_sha256'].items()), 'windows_source_identity')
        return {'checks': 15, 'records': 1}
    if spec['kind'] == 'conda-proxy':
        # The report binds each reviewed file to the candidate's own bytes.
        try:
            require(validate_conda_proxy(report, source) == report, 'conda_proxy_report_contract')
        except (ValueError, TypeError, KeyError):
            require(False, 'conda_proxy_report_contract')
        return {'checks': 2 * len(CONDA_PROXY_TESTS), 'records': 1}
    source_contracts = {
        'compose': (safe_compose_contract, len(COMPOSE_CHECKS)),
        'linux-install': (validate_linux_install, len(LINUX_INSTALL_CHECKS)),
        'offline-media': (validate_offline_media, len(OFFLINE_CHECKS) + sum(map(len, OFFLINE_PHASES.values()))),
        'terraform-provider': (validate_provider, len(IAC_BASE) + len(IAC_CLIENTS) * len(IAC_CHECKS)),
        'cargo': (validate_cargo, len(IAC_BASE) - 1 + len(CARGO_CHECKS)),
        'cargo-public': (validate_cargo_public, len(IAC_BASE) - 1 + len(CARGO_CHECKS) + len(CARGO_PUBLIC_CHECKS)),
        'npm-search': (validate_npm_search, len(IAC_BASE) - 1 + len(NPM_HOSTED) + len(NPM_CACHED)),
        'python-search': (validate_python_search, len(IAC_BASE) - 1 + len(PYTHON_HOSTED) + len(PYTHON_CACHED)),
        'oci-catalog': (validate_oci_catalog, len(IAC_BASE) - 1 + len(OCI_CATALOG_CHECKS)),
        'maven-index': (validate_maven_index, len(IAC_BASE) - 1 + len(MAVEN_INDEX_CHECKS)),
        'nuget-proxy': (validate_nuget_proxy, len(NUGET_PROXY_CHECKS)),
        'nuget-public': (validate_nuget_public, len(NUGET_PUBLIC_CHECKS)),
        'debian-apt': (validate_debian_apt, len(IAC_BASE) - 1 + len(DEBIAN_APT_CHECKS)),
        'composer-hosted': (validate_composer_hosted, len(IAC_BASE) - 1 + len(COMPOSER_HOSTED_CHECKS)),
        'conda-hosted': (validate_conda_hosted, len(IAC_BASE) - 1 + len(CONDA_HOSTED_CHECKS)),
        'cran-hosted': (validate_cran_hosted, len(IAC_BASE) - 1 + len(CRAN_HOSTED_CHECKS)),
    }
    if spec['kind'] in source_contracts:
        kind = spec['kind'].replace('-', '_')
        validator, checks = source_contracts[spec['kind']]
        try:
            require(validator(report) == report, kind + '_report_contract')
        except (ValueError, TypeError, KeyError):
            require(False, kind + '_report_contract')
        require(all(digest == hashlib.sha256(source(path)).hexdigest()
                    for path, digest in report['source_sha256'].items()), kind + '_source_identity')
        if spec['kind'] == 'cargo-public':
            require(all(digest == hashlib.sha256(source(path)).hexdigest()
                        for path, digest in report['public_source_sha256'].items()), 'cargo_public_fixture_source_identity')
        if spec['kind'] == 'oci-catalog':
            cached = oci_cached_selected(source)
            require(report['profile'] == (OCI_CACHED_PROFILE if cached else OCI_HOSTED_PROFILE), 'oci_catalog_profile_selection')
            if cached:
                checks += len(OCI_CACHED_CHECKS) + len(OCI_GROUP_CHECKS)
        if spec['kind'] == 'maven-index':
            cached = maven_cached_selected(source)
            require(report['profile'] == (MAVEN_CACHED_PROFILE if cached else MAVEN_HOSTED_PROFILE), 'maven_index_profile_selection')
            if cached:
                checks += len(MAVEN_CACHED_CHECKS) + len(MAVEN_GROUP_CHECKS)
        if spec['kind'] == 'nuget-proxy':
            combined = nuget_combined_selected(source)
            require(report['profile'] == (NUGET_COMBINED_PROFILE if combined else NUGET_PROXY_PROFILE), 'nuget_proxy_profile_selection')
            if combined:
                checks = len(NUGET_COMBINED_CHECKS)
        if spec['kind'] == 'debian-apt':
            named = debian_suite_selected(source)
            require(report['profile'] == (DEBIAN_SUITE_PROFILE if named else DEBIAN_FLAT_PROFILE), 'debian_apt_profile_selection')
            if named:
                checks += len(DEBIAN_SUITE_CHECKS)
        if spec['kind'] == 'conda-hosted':
            grouped, modern, modern_group = conda_selected_scopes(source)
            require(report['profile'] == CONDA_PROFILES[grouped, modern, modern_group], 'conda_hosted_profile_selection')
            if grouped:
                checks += len(CONDA_GROUP_CHECKS)
            if modern:
                checks += len(CONDA_MODERN_CHECKS)
            if modern_group:
                checks += len(CONDA_MODERN_GROUP_CHECKS)
        if spec['kind'] == 'cran-hosted':
            installed, history, grouped, proxied = cran_selected_scopes(source)
            require(report['profile'] == CRAN_PROFILES[installed, history, grouped, proxied], 'cran_hosted_profile_selection')
            if installed:
                checks += len(CRAN_INSTALL_CHECKS)
            if history:
                checks += len(CRAN_HISTORY_CHECKS)
            if grouped:
                checks += len(CRAN_GROUP_CHECKS)
            if proxied:
                checks += len(CRAN_PROXY_CHECKS)
        if spec['kind'] == 'composer-hosted':
            grouped = composer_group_selected(source)
            versions = composer_versions_selected(source)
            proxied = composer_proxy_selected(source)
            discovered = composer_search_selected(source)
            lifecycle = composer_lifecycle_selected(source)
            profile = COMPOSER_HOSTED_PROFILE
            if grouped:
                profile = COMPOSER_GROUP_PROFILE
                checks += len(COMPOSER_GROUP_CHECKS)
            if versions:
                profile = COMPOSER_VERSIONS_PROFILE
                checks += len(COMPOSER_VERSION_CHECKS)
            if proxied:
                profile = COMPOSER_PROXY_PROFILE
                checks += len(COMPOSER_PROXY_CHECKS)
            if discovered:
                profile = COMPOSER_SEARCH_PROFILE
                checks += len(COMPOSER_SEARCH_CHECKS)
            if lifecycle:
                profile = COMPOSER_LIFECYCLE_PROFILE
                checks += len(COMPOSER_LIFECYCLE_CHECKS)
            require(report['profile'] == profile and (not versions or grouped) and (not proxied or versions)
                    and (not discovered or proxied) and (not lifecycle or discovered), 'composer_hosted_profile_selection')
        return {'checks': checks, 'records': 1}
    require(report.get('status') == 'passed' and report.get('source_dirty') is False, 'custom_report_incomplete')
    if spec['kind'] == 'library':
        require(report.get('phase') == 'complete' and isinstance(report.get('checks'), list)
                and len(report['checks']) == 37 and report.get('sdk_version') == '10.0.403'
                and report.get('nuget_library_version') == '7.9.0.0'
                and report.get('go_build_identity') == {'vcs.modified': 'false', 'vcs.revision': candidate}, 'library_profile')
        mismatch_fields = {'mismatch_indexes'} | {prefix + suffix for prefix in
                          ['archive', 'comparison', 'dependency', 'id', 'nuspec', 'ordinal', 'property', 'range']
                          for suffix in ('_mismatches', '_mismatch_indexes')}
        observed_fields = {key for key in report if key.endswith(('_mismatches', '_mismatch_indexes')) or key == 'mismatch_indexes'}
        require(observed_fields == mismatch_fields and all(report[key] == [] for key in mismatch_fields), 'library_mismatch')
        for key in ('fixture_sha256', 'library_sha256', 'go_oracle_sha256', 'framework_library_sha256'):
            require(hash_value(report.get(key)), 'library_byte_identity')
        return {'checks': 37, 'records': 1}
    controls = ['verified-cold', 'verified-warm', 'fresh-consumer', 'zip-mismatch',
                'mod-mismatch', 'invalid-signature', 'authority-unavailable']
    require(type(report.get('schema')) is int and report['schema'] == 1 and report.get('required_controls') == controls
            and report.get('controls') == dict.fromkeys(controls, 'passed')
            and report.get('go_version') == '1.27.5' and hash_value(report.get('go_binary_sha256')), 'strict_client_controls')
    require(report.get('script_sha256') == hashlib.sha256(source('scripts/test_go_checksum_client.py')).hexdigest()
            and report.get('fixture_sha256') == hashlib.sha256(source('internal/server/testdata/go-checksum-public.json')).hexdigest(), 'strict_client_byte_identity')
    require(report.get('zip_rejected_first') is True and report.get('untrusted_zip_sum_retained') is False
            and report.get('retry_succeeded') is False
            and report.get('altered_inert_file_extracted') is False, 'strict_client_trust_state')
    return {'checks': 7, 'records': 1}


def declared_not_native(source, arch):
    """The journeys the candidate's own CI workflow declares not native to a
    Linux architecture (783e341), read from its matrix, never executed."""
    entries = NOT_NATIVE_DECLARATION.findall(source('.github/workflows/ci.yml'))
    declared = {a.decode(): p.decode() for a, p in entries}
    require(len(entries) == 2 and set(declared) == {'amd64', 'arm64'}, 'not_native_declaration')
    if not declared[arch]:
        return []
    match = re.fullmatch(r'\^\(((?:Test[A-Za-z0-9_]+\|){0,63}Test[A-Za-z0-9_]+)\)\$', declared[arch])
    require(match is not None, 'not_native_declaration')
    return match.group(1).split('|')


def validate_summary(summary, candidate, run_id, spec, baselines, source=None):
    identity(summary, candidate, run_id, spec)
    _, os_name, arch_name = spec['platform']
    arch = {'X64': 'amd64', 'ARM64': 'arm64'}[arch_name]
    fields = {'candidate', 'run_id', 'runner_os', 'runner_arch', 'generated_at', 'records', 'limits'}
    # Omitting the declaration is as misleading as changing its contents.
    if (spec['kind'] == 'native' and source is not None and '.github/workflows/ci.yml' in source.paths
            and b'not_native:' in source('.github/workflows/ci.yml')):
        excluded = declared_not_native(source, arch)
    else:
        excluded = []
    require((summary.get('not_run') == excluded if excluded else 'not_run' not in summary), 'summary_not_run')
    if excluded:
        fields.add('not_run')
    require(set(summary) == fields, 'summary_fields')
    records = summary['records']
    require(isinstance(records, list) and 0 < len(records) <= 100, 'summary_record_inventory')
    observed = []
    portable = None
    common_portable = None
    requirement_portable = None
    candidate_binaries = None
    pins = {row['binary']: row['source'] for row in baselines}
    expected_baselines = {(row['schema'], row['source']) for row in baselines}
    for record in records:
        require(isinstance(record, dict) and BASE_FIELDS <= set(record)
                and not set(record) - BASE_FIELDS - EXTRA_FIELDS, 'record_fields')
        require(record['status'] == 'passed' and hash_value(record['raw_report_sha256'])
                and record['source_dirty'] is not True, 'record_incomplete')
        name = record['report']
        require(isinstance(name, str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,127}\.json', name), 'record_name')
        for key in ('checks', 'cases'):
            require(record[key] is None or type(record[key]) is int and 0 < record[key] <= 1000000, 'record_count')
        require(record['checks'] is not None or record['cases'] is not None, 'empty_record')
        for key, validate in CONTRACTS.items():
            if key in record:
                try:
                    require(validate(record[key], 'passed') == record[key], 'typed_report_contract')
                except (ValueError, TypeError, KeyError):
                    require(False, 'typed_report_contract')
        artifacts = record.get('artifacts', [])
        require(isinstance(artifacts, list) and len(artifacts) <= 16, 'binary_inventory')
        seen = set()
        for artifact in artifacts:
            require(isinstance(artifact, dict) and artifact.get('path') not in seen
                    and hash_value(artifact.get('sha256')), 'binary_identity')
            path = artifact['path']
            seen.add(path)
            if path == '.cache/bin/oras':
                require(set(artifact) == {'path', 'sha256'}, 'binary_identity')
                continue
            expected = candidate if path in ('.cache/ci-build/cratectl', '.cache/ci-build/cratectld') else pins.get(path)
            require(expected is not None and set(artifact) == {'path', 'sha256', 'build'}
                    and artifact['build'] == {'GOARCH': arch, 'GOOS': 'linux' if os_name == 'Linux' else 'darwin',
                                              'vcs.modified': 'false', 'vcs.revision': expected}, 'binary_source_identity')
        if spec['kind'] != 'security' and not (spec['kind'] == 'upgrades' and name.startswith('historical-build-')):
            required_binaries = {'.cache/ci-build/cratectl', '.cache/ci-build/cratectld'}
            require(required_binaries <= seen, 'candidate_binary_inventory_missing')
            current = {a['path']: a['sha256'] for a in artifacts if a['path'] in required_binaries}
            require(candidate_binaries is None or candidate_binaries == current, 'candidate_binary_identity_changed')
            candidate_binaries = current
        if artifacts:
            require(record['source_dirty'] is False and record['build_source_matches_candidate'] is True, 'binary_source_identity')
        if 'browser' in record:
            browser = record['browser']
            expected = (19 if source is None else browser_tests(source)) if spec['kind'] == 'native' else 1
            require(browser == {'expected': expected, 'unexpected': 0, 'skipped': 0, 'flaky': 0}, 'browser_incomplete')
        if 'baselines' in record:
            rows = record['baselines']
            require(isinstance(rows, list) and len(rows) == len(baselines)
                    and all(isinstance(row, dict) and set(row) == {'schema', 'source', 'binary_sha256'} and hash_value(row['binary_sha256']) for row in rows)
                    and {(row['schema'], row['source']) for row in rows} == expected_baselines, 'historical_baselines')
        if 'expected_schema' in record and source is not None and hasattr(source, 'schema'):
            require(record['expected_schema'] == source.schema, 'upgrade_schema_target')
        if 'go_export_portability_contract' in record:
            require(portable is None, 'portable_inventory')
            portable = record['go_export_portability_contract']
            require(portable['role'] == spec['kind'] and portable['source_run_id'] == str(run_id), 'portable_identity')
            if source is not None:
                require(portable['script_sha256'] == hashlib.sha256(source('scripts/conformance_go_export_portable.py')).hexdigest()
                        and portable['fixture_source_sha256'] == hashlib.sha256(source('internal/store/go_module_offline_integration_test.go')).hexdigest(), 'portable_source_identity')
        if 'go_common_export_portability_contract' in record:
            require(common_portable is None, 'common_portable_inventory')
            common_portable = record['go_common_export_portability_contract']
            require(common_portable['role'] == spec['kind'] and common_portable['source_run_id'] == str(run_id), 'common_portable_identity')
            if source is not None:
                bindings = {'script_sha256': 'scripts/conformance_go_common_export_portable.py',
                            'fixture_source_sha256': 'internal/server/go_module_export_collect_integration_test.go',
                            'capsule_source_sha256': 'internal/server/go_module_export_common_portable_integration_test.go',
                            'graph_fixture_source_sha256': 'internal/server/go_common_graph_fixture_test.go',
                            'native_helper_sha256': 'scripts/ci/go_set_offline_native.py',
                            'process_helper_sha256': 'scripts/ci/owned_child_process.py',
                            'decoder_sha256': 'scripts/go_common_export_fixture.py'}
                require(all(common_portable[key] == hashlib.sha256(source(path)).hexdigest() for key, path in bindings.items()), 'common_portable_source_identity')
        if 'go_requirement_export_portability_contract' in record:
            require(requirement_portable is None, 'requirement_portable_inventory')
            requirement_portable = record['go_requirement_export_portability_contract']
            require(requirement_portable['role'] == spec['kind'] and requirement_portable['source_run_id'] == str(run_id), 'requirement_portable_identity')
            if source is not None:
                bindings = {'script_sha256': 'scripts/conformance_go_requirement_export_portable.py',
                            'fixture_source_sha256': 'internal/server/go_module_export_collect_integration_test.go',
                            'capsule_source_sha256': 'internal/server/go_module_export_requirement_portable_integration_test.go',
                            'graph_fixture_source_sha256': 'internal/server/go_module_fixture_test.go',
                            'native_helper_sha256': 'scripts/ci/go_requirement_offline_native.py',
                            'probe_helper_sha256': 'scripts/ci/go_set_offline_native.py',
                            'process_helper_sha256': 'scripts/ci/owned_child_process.py',
                            'decoder_sha256': 'scripts/go_requirement_export_fixture.py',
                            'reader_source_sha256': 'scripts/go_common_export_fixture.py'}
                require(all(requirement_portable[key] == hashlib.sha256(source(path)).hexdigest() for key, path in bindings.items()), 'requirement_portable_source_identity')
        if 'go_module_contract' in record and source is not None:
            fixture = source('scripts/conformance_go.py')
            contract = record['go_module_contract']
            require(contract['fixture_source_sha256'] == hashlib.sha256(fixture).hexdigest(), 'go_fixture_source_identity')
            require(all(contract['publisher_sha256'].get(key) == value for key, value in go_deterministic_bindings(fixture).items()), 'go_publisher_fixture_identity')
        observed.append(record)

    kind = spec['kind']
    required = {'go': ('go_module_contract', 312), 'gradle': ('gradle_contract', 199),
                'ivy': ('ivy_contract', 666), 'sbt': ('sbt_contract', 269),
                'producer': ('go_export_portability_contract', 3), 'consumer': ('go_export_portability_contract', 13)}
    requires_common = source is not None and 'scripts/conformance_go_common_export_portable.py' in getattr(source, 'paths', ())
    requires_requirement = source is not None and 'scripts/conformance_go_requirement_export_portable.py' in getattr(source, 'paths', ())
    if kind in ('producer', 'consumer') and requires_requirement:
        old = [r for r in observed if 'go_export_portability_contract' in r]
        common = [r for r in observed if 'go_common_export_portability_contract' in r]
        requirement = [r for r in observed if 'go_requirement_export_portability_contract' in r]
        require(requires_common and len(observed) == 3 and len(old) == len(common) == len(requirement) == 1
                and len({id(old[0]), id(common[0]), id(requirement[0])}) == 3
                and old[0]['checks'] == (3 if kind == 'producer' else 13)
                and common[0]['checks'] == (4 if kind == 'producer' else 14)
                and requirement[0]['checks'] == (4 if kind == 'producer' else 14), 'requirement_profile_report_inventory')
    elif kind in ('producer', 'consumer') and requires_common:
        old = [r for r in observed if 'go_export_portability_contract' in r]
        common = [r for r in observed if 'go_common_export_portability_contract' in r]
        require(len(observed) == 2 and len(old) == len(common) == 1 and old[0] is not common[0]
                and old[0]['checks'] == (3 if kind == 'producer' else 13)
                and common[0]['checks'] == (4 if kind == 'producer' else 14), 'common_profile_report_inventory')
    elif kind in required:
        field, count = required[kind]
        require(len(observed) == 1 and field in observed[0] and observed[0]['checks'] == count, 'profile_report_inventory')
    elif kind == 'security':
        require(len(observed) == 1 and observed[0]['report'] == 'gitleaks-rule-fixtures.json' and observed[0]['cases'] == SECRET_RULE_CASES, 'security_report_inventory')
    elif kind == 'native':
        expected = dict(NATIVE_COUNTS)
        if source is not None:
            expected['conformance'] = CONFORMANCE_CHECKS
        if arch == 'amd64':
            expected['console'] = 151 if source is None else CONSOLE_CHECKS
        counts = {}
        for record in observed:
            prefix = next((key for key in expected if record['report'].startswith(key + '-')), None)
            require(prefix is not None and prefix not in counts, 'native_report_inventory')
            counts[prefix] = record['checks']
            if prefix == 'console':
                require('browser' in record and record.get('workflow') == 'all', 'browser_incomplete')
            if prefix == 'conformance':
                require('maven_cache_contract' in record and 'journal_checkpoint_contract' in record, 'native_report_contracts')
        require(counts == expected, 'native_report_counts')
    elif kind == 'oci':
        fixture = 'scripts/conformance_oci_clients.py'
        private_helm = (source is not None and fixture in source.paths
                        and b'verify_file_only_helm_login(PRIVATE,' in source(fixture))
        expected_checks = 219 if private_helm else 214
        require(len(observed) == 1 and observed[0]['checks'] == expected_checks
                and observed[0].get('phase') == 'complete', 'oci_report_inventory')
        record = observed[0]
        require(set(record.get('client_versions', {})) == {'docker', 'docker_engine', 'buildx', 'podman', 'helm'}
                and set(record.get('client_binary_sha256', {})) == {'docker', 'podman', 'helm'}
                and all(hash_value(v) for v in record['client_binary_sha256'].values())
                and record.get('client_packages', {}).get('podman', {}).get('architecture') == arch
                and isinstance(record.get('subjects'), list) and 0 < len(record['subjects']) <= 32, 'oci_client_identity')
    elif kind == 'upgrades':
        require(len(observed) == len(baselines) + 5, 'upgrade_report_inventory')
        history = [r for r in observed if r['report'].startswith('historical-build-')]
        lifecycle = [r for r in observed if r['report'].startswith('lifecycle-')]
        require(len(history) == 1 and 'baselines' in history[0] and history[0]['checks'] == len(baselines)
                and len(lifecycle) == len(baselines)-1 and {r.get('baseline_version') for r in lifecycle} == {b['schema'] for b in baselines if b['schema'] is not None}, 'upgrade_baseline_inventory')
        historical_hashes = {row['schema']: row['binary_sha256'] for row in history[0]['baselines']}
        historical_paths = {row['binary']: row['schema'] for row in baselines}
        for record in lifecycle:
            version = record['baseline_version']
            original = [a for a in record.get('artifacts', []) if a['path'] in historical_paths]
            require(len(original) == 1 and historical_paths[original[0]['path']] == version
                    and original[0]['sha256'] == historical_hashes[version], 'upgrade_historical_binary_identity')
        observed_counts = {13: 70, 14: 81, 15: 96, 16: 96, 17: 122, 18: 122}
        for record in lifecycle:
            version = record['baseline_version']
            if version in observed_counts:
                require(record['checks'] == observed_counts[version], 'upgrade_baseline_checks')
        require({r['report'].split('-')[0] for r in observed} == {'historical', 'lifecycle', 'repairs', 'retention', 'schedules', 'schema'}, 'upgrade_report_inventory')
    elif kind.startswith('browser-'):
        journey = kind.removeprefix('browser-')
        require(len(observed) == 5 and all(r.get('workflow') == journey and 'browser' in r for r in observed), 'focused_browser_inventory')
    else:
        require(False, 'unsupported_report_profile')
    paired = [portable, common_portable, requirement_portable] if requires_requirement else [portable, common_portable] if requires_common else portable
    return {'records': len(observed), 'checks': sum(r['checks'] or r['cases'] or 0 for r in observed),
            'raw_report_sha256': [r['raw_report_sha256'] for r in observed]}, paired if kind in ('producer', 'consumer') else portable
