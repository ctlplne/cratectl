#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Export a bounded Conda proxy result without publishing Go test output."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'ctlplne.dev/cratectl/internal/server'
TESTS = (
    'TestCondaProxyPinsOriginalBytesAndFencesCatalogReplacement',
    'TestCondaProxyInterruptedArchiveDoesNotPublishPartialBytes',
    'TestCondaGroupComposesProxyMemberUnderPlatformOwnership',
    'TestCondaProxyDaemonCrashMidFillPublishesNothingAndRecovers',
    'TestCondaProxyDaemonCrashMidCatalogPublishesNothingAndRecovers',
)
FILES = (
    '.github/workflows/conda-proxy.yml',
    'Makefile',
    'scripts/ci/bootstrap_linux.sh',
    'scripts/ci/conda_proxy_evidence.py',
    'scripts/ci/test_conda_proxy_evidence.py',
    'internal/server/conda.go',
    'internal/server/conda_group_proxy_integration_test.go',
    'internal/server/conda_proxy.go',
    'internal/server/conda_proxy_crash_integration_test.go',
    'internal/server/conda_proxy_integration_test.go',
    'internal/server/conda_proxy_interruption_integration_test.go',
    'internal/server/resolve.go',
    'internal/store/conda_group.go',
    'internal/store/conda_proxy.go',
)
PINS = {
    'X64': ('amd64', '366cd9cd8be14df1ab8ed50352a82111082a36686b2d389fdb79a92c3fafb3e3'),
    'ARM64': ('arm64', '9f93b974adcb4d166996af969b6cd371287d1a3e52733704727884d9b74cb7a7'),
}
HEX40 = re.compile(r'[0-9a-f]{40}\Z')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
RUN_ID = re.compile(r'[1-9][0-9]{0,17}\Z')
MAX_LOG = 4 << 20
MAX_REPORT = 64 << 10
LIMITS = [
    'Only exact test verdicts, reviewed source/binary digests and clean build identity are exported; raw Go output and private runner credentials stay on the disposable runner.',
    'The selected tests cover a controlled Conda proxy graph, HTTP cancellation/range recovery, a killed daemon process during archive and catalog fills and a hosted/proxy group served through one pinned platform channel. They do not prove micromamba itself resumes an interrupted transfer, production scale or full GOAL.md readiness.',
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path, limit=128 << 20):
    if not path.is_file() or path.stat().st_size > limit:
        raise ValueError('reviewed binary is missing or exceeds its byte budget')
    hash_value = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1 << 20):
            hash_value.update(chunk)
    return hash_value.hexdigest()


def parse_phase(raw):
    """Count exact Go test events. Never copy an Output field into the report."""
    if not raw or len(raw) > MAX_LOG:
        raise ValueError('Go test event stream is absent or exceeds its byte budget')
    seen = {name: {'run': 0, 'pass': 0} for name in TESTS}
    package_pass = 0
    for line in raw.splitlines():
        if not line or len(line) > 1 << 16:
            raise ValueError('Go test event line is empty or unbounded')
        try:
            event = json.loads(line)
        except (ValueError, UnicodeDecodeError) as error:
            raise ValueError('Go test event is malformed') from error
        if not isinstance(event, dict) or event.get('Package') != PACKAGE:
            raise ValueError('Go test event has an unexpected package')
        action, name = event.get('Action'), event.get('Test', '')
        if action not in {'start', 'run', 'output', 'pass', 'fail', 'skip', 'pause', 'cont'}:
            raise ValueError('Go test event action is unreviewed')
        if name:
            if name not in seen:
                raise ValueError('Go test selected an unexpected test')
            if action in ('fail', 'skip'):
                raise ValueError('Go test failed or skipped a required test')
            if action in ('run', 'pass'):
                seen[name][action] += 1
        elif action in ('fail', 'skip'):
            raise ValueError('Go test package failed or skipped')
        elif action == 'pass':
            package_pass += 1
    if package_pass != 1 or any(counts != {'run': 1, 'pass': 1} for counts in seen.values()):
        raise ValueError('Go test did not pass both exact tests and its package')
    return {'tests': list(TESTS), 'jsonl_sha256': digest(raw), 'jsonl_bytes': len(raw)}


def build_identity(binary, go):
    output = subprocess.check_output([go, 'version', '-m', str(binary)], text=True, timeout=15)
    settings = {}
    for line in output.splitlines():
        parts = line.strip().split('\t')
        if len(parts) == 2 and parts[0] == 'build' and '=' in parts[1]:
            key, value = parts[1].split('=', 1)
            if key in ('vcs.revision', 'vcs.modified', 'GOOS', 'GOARCH'):
                settings[key] = value
    return settings


def validate(report, source):
    keys = {'schema', 'profile', 'candidate', 'run_id', 'runner_os', 'runner_arch', 'status',
            'source_dirty', 'source_sha256', 'daemon_sha256', 'daemon_build',
            'client_version', 'client_sha256', 'postgres_version_num', 'phases',
            'goal_complete', 'broad_readiness', 'limits'}
    if type(report) is not dict or set(report) != keys or report['schema'] != 1 or \
            report['profile'] != 'cratectl-conda-proxy-native-v1' or report['status'] != 'passed' or \
            report['runner_os'] != 'Linux' or report['runner_arch'] not in PINS or \
            report['source_dirty'] is not False or report['goal_complete'] is not False or \
            report['broad_readiness'] is not False or report['limits'] != LIMITS:
        raise ValueError('Conda proxy report status or field set is invalid')
    candidate, arch = report['candidate'], report['runner_arch']
    if not isinstance(candidate, str) or not HEX40.fullmatch(candidate) or \
            not isinstance(report['run_id'], str) or not RUN_ID.fullmatch(report['run_id']):
        raise ValueError('Conda proxy report has no exact candidate or run identity')
    hashes = report['source_sha256']
    if type(hashes) is not dict or set(hashes) != set(FILES) or any(
            not isinstance(hashes[path], str) or not HEX64.fullmatch(hashes[path]) or
            hashes[path] != digest(source(path)) for path in FILES):
        raise ValueError('Conda proxy report source hashes do not match the candidate')
    expected_arch, client_pin = PINS[arch]
    if report['client_version'] != '2.9.0' or report['client_sha256'] != client_pin or \
            report['postgres_version_num'] != 160016 or \
            not isinstance(report['daemon_sha256'], str) or not HEX64.fullmatch(report['daemon_sha256']) or \
            report['daemon_build'] != {'vcs.revision': candidate, 'vcs.modified': 'false',
                                       'GOOS': 'linux', 'GOARCH': expected_arch}:
        raise ValueError('Conda proxy native client, PostgreSQL or daemon identity is invalid')
    phases = report['phases']
    if type(phases) is not dict or set(phases) != {'normal', 'race'}:
        raise ValueError('Conda proxy report has incomplete test phases')
    for phase in phases.values():
        if type(phase) is not dict or set(phase) != {'tests', 'jsonl_sha256', 'jsonl_bytes'} or \
                phase['tests'] != list(TESTS) or not isinstance(phase['jsonl_sha256'], str) or \
                not HEX64.fullmatch(phase['jsonl_sha256']) or type(phase['jsonl_bytes']) is not int or \
                not 0 < phase['jsonl_bytes'] <= MAX_LOG:
            raise ValueError('Conda proxy phase did not prove the exact test selection')
    return report


def collect(root, environment):
    candidate = environment.get('GITHUB_SHA', '')
    arch = environment.get('RUNNER_ARCH', '')
    if not HEX40.fullmatch(candidate) or arch not in PINS or environment.get('RUNNER_OS') != 'Linux' or \
            not RUN_ID.fullmatch(environment.get('GITHUB_RUN_ID', '')):
        raise ValueError('Conda proxy report requires an exact native CI identity')
    git = lambda *args: subprocess.check_output(['git', *args], cwd=root, text=True, timeout=15).strip()
    if git('rev-parse', 'HEAD') != candidate or git('status', '--porcelain'):
        raise ValueError('Conda proxy report requires a clean candidate checkout')
    source = lambda path: subprocess.check_output(['git', 'show', f'{candidate}:{path}'], cwd=root, timeout=15)
    client = root / '.cache/cratectl-conda-tools/micromamba'
    daemon = root / '.cache/ci-build/cratectld'
    if subprocess.check_output([str(client), '--no-rc', '--version'], text=True, timeout=15).strip() != '2.9.0':
        raise ValueError('Conda proxy stock client version changed')
    container = environment.get('CRATECTL_CI_POSTGRES_CONTAINER_ID', '')
    if not HEX64.fullmatch(container):
        raise ValueError('Conda proxy PostgreSQL service identity is invalid')
    version = subprocess.check_output(['docker', 'exec', container, 'psql', '-X', '-At', '-v', 'ON_ERROR_STOP=1',
                                       '-U', 'cratectl_owner', '-d', 'cratectl', '-c', 'SHOW server_version_num'],
                                      text=True, timeout=15).strip()
    if version != '160016':
        raise ValueError('Conda proxy PostgreSQL server is not the pinned 16.16 release')
    phases = {}
    for mode in ('normal', 'race'):
        raw_path = root / f'.private/ci-conda-{mode}.jsonl'
        if not raw_path.is_file() or raw_path.stat().st_size > MAX_LOG:
            raise ValueError('Conda proxy private Go test events are missing or unbounded')
        phases[mode] = parse_phase(raw_path.read_bytes())
    report = {
        'schema': 1, 'profile': 'cratectl-conda-proxy-native-v1', 'candidate': candidate,
        'run_id': environment['GITHUB_RUN_ID'], 'runner_os': 'Linux', 'runner_arch': arch,
        'status': 'passed', 'source_dirty': False,
        'source_sha256': {path: digest(source(path)) for path in FILES},
        'daemon_sha256': file_digest(daemon), 'daemon_build': build_identity(daemon, environment.get('GO', 'go')),
        'client_version': '2.9.0', 'client_sha256': file_digest(client, 30_000_000),
        'postgres_version_num': int(version),
        'phases': phases,
        'goal_complete': False, 'broad_readiness': False, 'limits': LIMITS,
    }
    validate(report, source)
    return report


def main():
    if len(sys.argv) == 1:
        report = collect(ROOT, os.environ)
        output = ROOT / '.cache/ci-conda-proxy.json'
        output.parent.mkdir(exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + '\n')
        print('PASS: bounded Conda proxy native report proves both exact tests in normal and race phases')
    elif len(sys.argv) == 3 and sys.argv[1] == 'verify':
        path = Path(sys.argv[2])
        if not path.is_file() or path.stat().st_size > MAX_REPORT:
            raise ValueError('Conda proxy report is missing or unbounded')
        report = json.loads(path.read_bytes())
        candidate = report.get('candidate', '') if isinstance(report, dict) else ''
        if not isinstance(candidate, str) or not HEX40.fullmatch(candidate):
            raise ValueError('Conda proxy report candidate is invalid')
        source = lambda name: subprocess.check_output(['git', 'show', f'{candidate}:{name}'], cwd=ROOT, timeout=15)
        validate(report, source)
        print('PASS: Conda proxy report has exact candidate, source and native test identities')
    else:
        raise SystemExit('usage: conda_proxy_evidence.py [verify REPORT]')


if __name__ == '__main__':
    main()
