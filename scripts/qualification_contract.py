# SPDX-License-Identifier: BUSL-1.1
"""Explicit schema, tool and artifact targets shared by qualification fixtures.

Advance the schema target only with an appended migration and frozen-receipt
evidence. Never derive the expected version from the database under test.
"""

import os
import json
import re
from pathlib import Path

CURRENT_SCHEMA = 23
CURRENT_TENANT_TABLES = 102

# A focused run must select exactly one test and its own browser proof.
CONSOLE_TEST_COUNT = 29
CONSOLE_FOCUSED_SPECS = {
    'repair': 'zzzz-repair.spec.mjs',
    'retention': 'zzzzzz-retention.spec.mjs',
    'retention-schedule': 'zzzzzzz-retention-schedule.spec.mjs',
    'nuget': 'zzzzzzzzzzzz-nuget.spec.mjs',
    'helm': 'zzzzzzzzzzzzzzz-helm.spec.mjs',
    'jetbrains': 'jetbrains.spec.mjs',
    'agent-plugins': 'agent-plugins.spec.mjs',
    'vsix': 'vsix.spec.mjs',
    'staging-reclaim': 'zzzzzzzzzzzzz-staging-reclaim.spec.mjs',
    'cas-reclaim': 'zzzzzzzzzzzzzz-cas-reclaim.spec.mjs',
    'credentials': 'zzzzzzzzzzzzzzzz-credentials.spec.mjs',
    'go-retired-export': 'zzzzzzzzzzzzzzzzz-go-retired-export.spec.mjs',
}


def native_database_passwords(environment):
    """Only accept the two local DSNs issued by scripts/native_db.py."""
    def password(key, role):
        match = re.fullmatch(
            rf'postgres://{role}:([A-Za-z0-9_-]{{32,128}})@127\.0\.0\.1:35432/cratectl\?sslmode=disable',
            environment.get(key, ''))
        if not match:
            raise ValueError('Use scripts/native_db.py with the owned loopback database')
        return match[1]

    return password('CRATECTL_OWNER_DSN', 'cratectl_owner'), password('CRATECTL_DSN', 'cratectl_app')


def dotnet_sdk_pin(root=None):
    """Keep native feed and library comparisons on one exact stable SDK."""
    path = Path(root or Path(__file__).resolve().parents[1]) / 'global.json'
    if path.stat().st_size > 4096:
        raise ValueError('Qualification SDK pin exceeds its byte budget')
    document = json.loads(path.read_bytes())
    sdk = document.get('sdk') if isinstance(document, dict) else None
    if (not isinstance(document, dict) or set(document) != {'sdk'} or not isinstance(sdk, dict)
            or set(sdk) != {'version', 'rollForward', 'allowPrerelease'}
            or not isinstance(sdk['version'], str)
            or not re.fullmatch(r'10\.\d{1,3}\.\d{1,5}', sdk['version'])
            or sdk['rollForward'] != 'disable' or sdk['allowPrerelease'] is not False):
        raise ValueError('Qualification requires an exact stable SDK10 pin without roll-forward')
    return sdk['version']


def validate_historical_build(metadata, source, goos, goarch):
    """Reject stale, dirty or cross-built historical qualification artifacts."""
    settings = {}
    for line in metadata.splitlines():
        fields = line.strip().split('\t')
        if len(fields) == 2 and fields[0] == 'build' and '=' in fields[1]:
            key, value = fields[1].split('=', 1)
            settings[key] = value
    expected = {'vcs': 'git', 'vcs.revision': source, 'vcs.modified': 'false', 'GOOS': goos, 'GOARCH': goarch}
    if any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError('Historical build does not match its clean native source identity')
    return settings


def candidate_binary_directory(override=None):
    """Select owned qualification artifacts without replacing the active bin."""
    root = Path(__file__).resolve().parents[1]
    folder = Path(override or os.environ.get('CRATECTL_QUALIFICATION_BIN_DIR') or root / 'bin')
    if not folder.is_absolute():
        folder = root / folder
    folder = folder.resolve()
    if not folder.is_relative_to(root):
        raise ValueError('Qualification binaries must stay inside the cratectl workspace')
    return folder


def candidate_artifact_names():
    root = Path(__file__).resolve().parents[1]
    return [str((candidate_binary_directory() / name).relative_to(root)) for name in ['cratectld', 'cratectl']]


def reviewed_check_count(name):
    """The number of checks the campaign verifier requires of a suite in CI.

    The suites compare themselves with it, so a check that was added or lost
    without review fails there and not hours later at acceptance."""
    text = (Path(__file__).resolve().parent / 'ci/campaign_reports.py').read_text()
    found = re.findall(rf'^{name} = (\d+)$', text, re.MULTILINE)
    if len(found) != 1:
        raise ValueError(f'{name} is not one reviewed number')
    return int(found[0])
