#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Print bounded, credential-free Playwright failure locations from private reports."""

import json
from pathlib import Path
import re

def safe_focus_target(message):
    for label, value in [('Verified repair source file', 'verified_source'), ('Repair reason', 'repair_reason')]:
        if label in message:
            return value
    return 'unknown'


def safe_error_kind(message):
    # Source frames embedded later in the message can mention unrelated
    # matchers. Classify only the actual error header.
    lines = re.sub(r'\x1b\[[0-9;]*m', '', message).splitlines()
    header = next((line for line in lines if line.strip()), '')
    if 'response.json' in header or 'Network.getResponseBody' in header:
        return 'response_body'
    if 'locator.click' in header and 'strict mode violation' in header:
        return 'locator_ambiguous'
    for marker, kind in [('toBeFocused', 'assert_focus'), ('toBeVisible', 'assert_visible'), ('toEqual', 'assert_equal'), ('toBe(', 'assert_value'), ('page.waitForResponse', 'response_wait'), ('locator.click', 'click')]:
        if marker in header:
            return kind
    if 'timeout' in header.lower():
        return 'timeout'
    return 'unclassified'


# Phrases of Playwright's call log and of the console itself. They are the same in
# every run, so they say why a click never happened without showing the page.
CALL_LOG = ('waiting for getBy', 'waiting for locator', 'locator resolved to', 'element is not visible', 'element is not enabled', 'element is not stable',
            'element was detached from the DOM', 'intercepts pointer events', 'element is outside of the viewport', 'click action done')
PAGE = ('Loading current data', 'Unable to load this view', 'Refresh failed', 'Access denied', 'expired or was revoked', 'Under your control.',
        'Create your first repository', 'Repository ready', 'Request confirmed.', 'Original request confirmed.', 'connection_lost', 'invalid_response',
        'dependency_failure', 'transfer_saturated', 'tenant_saturated', 'request_failed', 'Clear search', 'Change the search or return to the first page', '- dialog', '- row ')


def safe_phrases(text, phrases):
    return '; '.join(f'{phrase.strip("- ")} x{text.count(phrase)}' for phrase in phrases if phrase in text)


def safe_search_box(page):
    box = re.search(r'searchbox "[^"]*"[^:\n]*(:?)', page)
    return '' if box is None else 'search box holds text' if box.group(1) else 'search box is empty'


def safe_numbers(message):
    # A status or a count says which answer was wrong. Anything longer stays private.
    said = dict(re.findall(r'^(Expected|Received): +(\d{1,4})$', re.sub(r'\x1b\[[0-9;]*m', '', message), re.M))
    return f'expected {said["Expected"]}, received {said["Received"]}' if len(said) == 2 else ''


def page_at_the_end(result):
    for attachment in result.get('attachments', [])[:20]:
        path = Path(str(attachment.get('path') or ''))
        if attachment.get('name') == 'error-context' and path.is_file() and path.stat().st_size <= 4 << 20:
            # The page, or the part that a check looked at. The test's source follows.
            return '\n'.join(re.findall(r'```yaml\n(.*?)\n```', path.read_text(errors='replace'), re.DOTALL))
    return ''


def safe_axe_findings(proof, states=None):
    if states is None:
        states = {'exact byte repair form', 'byte repair impact preview', 'repair awaiting source', 'repair rejects incorrect source digest', 'repair verified with immutable observation'}
    lines = []
    observations = proof.get('accessibility', []) if isinstance(proof, dict) else []
    if not isinstance(observations, list):
        return lines
    for observation in observations[:10]:
        if not isinstance(observation, dict):
            continue
        if not isinstance(observation.get('state'), str) or observation['state'] not in states:
            continue
        findings = observation.get('findings', [])
        if not isinstance(findings, list):
            continue
        for finding in findings[:20]:
            if not isinstance(finding, dict):
                continue
            rule, impact, nodes = finding.get('id', ''), finding.get('impact'), finding.get('nodes')
            if not isinstance(rule, str) or not re.fullmatch('[a-z][a-z0-9-]{0,79}', rule) or impact not in ('minor', 'moderate', 'serious', 'critical', None) or type(nodes) is not int or not 0 <= nodes <= 10000:
                continue
            lines.append(f'{observation["state"]}: rule={rule} impact={impact} nodes={nodes}')
    return lines


def safe_go_export_progress(proof):
    if not isinstance(proof, dict):
        return []
    phases = {'connect', 'commands', 'import-command', 'create', 'unsafe', 'loading', 'denied', 'expiry', 'reader', 'complete'}
    states = {'export historical source list', 'export collection command scroll region',
              'export explicit destination import instructions', 'export unsigned preview and current recheck',
              'export unsafe generation', 'export unreconciled expiry', 'export reader denied'}
    lines = []
    if isinstance(proof.get('phase'), str) and proof['phase'] in phases:
        lines.append('Hosted export workflow phase: ' + proof['phase'])
    if isinstance(proof.get('checks'), list) and len(proof['checks']) <= 32:
        lines.append(f'Hosted export workflow progress: {len(proof["checks"])} completed checks')
    lines.extend('Hosted export accessibility finding: ' + line for line in safe_axe_findings(proof, states))
    return lines


def safe_nuget_progress(proof):
    phases = {'connect', 'create_repository', 'client_configuration', 'publication_and_grants', 'exact_review', 'policy_denial', 'retained_lifecycle', 'grant_revocation', 'complete'}
    lines = []
    if proof.get('phase') in phases:
        lines.append('NuGet workflow phase: ' + proof['phase'])
    if isinstance(proof.get('checks'), list) and len(proof['checks']) <= 32:
        lines.append(f'NuGet workflow progress: {len(proof["checks"])} completed checks')
    return lines


def specs(suite):
    yield from suite.get('specs', [])
    for child in suite.get('suites', []):
        yield from specs(child)


def nonpassing(report):
    return [(spec, test) for suite in report.get('suites', []) for spec in specs(suite)
            for test in spec.get('tests', []) if test.get('status') != 'expected']


def proof_of(folder, name):
    path = folder / name
    return json.loads(path.read_text()) if path.is_file() and path.stat().st_size <= 1 << 20 else None


def summarize(folder, report):
    proof = proof_of(folder, 'repair-browser-proof.json')
    if proof is not None:
        if proof.get('phase') in ('fixture', 'connect', 'open_repair', 'create_operation', 'source_focus', 'source_accessibility', 'navigate_jobs', 'resume_source', 'wrong_source', 'exact_source', 'credential_checks', 'complete'):
            print('Repair workflow phase: ' + proof['phase'])
        if isinstance(proof.get('checks'), list):
            print(f'Repair workflow progress: {len(proof["checks"])} completed checks')
        for finding in safe_axe_findings(proof):
            print('Repair accessibility finding: ' + finding)
    for name, safe in [('nuget-browser-proof.json', safe_nuget_progress), ('go-export-browser-proof.json', safe_go_export_progress)]:
        proof = proof_of(folder, name)
        for line in safe(proof) if proof is not None else []:
            print(line)
    stats = report.get('stats', {})
    print('Playwright counts: ' + ', '.join(f'{key}={int(stats.get(key, 0))}' for key in ('expected', 'unexpected', 'skipped', 'flaky')))
    failed = nonpassing(report)
    for spec, test in failed[:20]:
        source = Path(str(spec.get('file', 'unknown'))).name
        line = int(spec.get('line', 0))
        print(f'Nonpassing test: {source}:{line}; status={test.get("status", "unknown")}')
        for result in test.get('results', [])[-2:]:
            print(f'  attempt={result.get("retry", 0)} status={result.get("status", "unknown")}')
            message = ''
            for error in result.get('errors', [])[:3]:
                location = error.get('location') or {}
                if location:
                    print(f'  error location: {Path(str(location.get("file", "unknown"))).name}:{int(location.get("line", 0))}:{int(location.get("column", 0))}')
                message = str(error.get('message', ''))
            kind = safe_error_kind(message)
            print('  error kind: ' + kind)
            if safe_numbers(message):
                print('  numbers: ' + safe_numbers(message))
            if kind == 'assert_focus':
                print('  focus target: ' + safe_focus_target(message))
            for title, text, phrases in (('call log', message[message.find('Call log:'):] if 'Call log:' in message else '', CALL_LOG), ('page', page_at_the_end(result), PAGE)):
                said = safe_phrases(re.sub(r'\x1b\[[0-9;]*m', '', text), phrases)
                if title == 'page' and text:
                    said = '; '.join(part for part in (said, safe_search_box(text)) if part) or 'none of the known phrases'
                if said:
                    print(f'  {title}: {said}')
    if len(failed) > 20:
        print(f'{len(failed) - 20} more nonpassing tests omitted.')


def main():
    root = Path(__file__).resolve().parents[2]
    # The merged report is written once every batch has passed. A failed one leaves
    # its own. A job can run the console in several browsers.
    runs = {}
    for path in sorted((root / '.private/console-conformance').glob('*/browser-results*.json'), key=lambda path: path.stat().st_mtime):
        runs[path.parent] = path
    if not runs:
        print('No private Playwright JSON report was produced; inspect the preceding CI step.')
        raise SystemExit(0)
    reports = [(folder, json.loads(path.read_text())) for folder, path in runs.items()]
    failed = [entry for entry in reports if nonpassing(entry[1])]
    for number, (folder, report) in enumerate((failed or reports)[-4:], 1):
        print(f'Browser run {number}')
        summarize(folder, report)


if __name__ == '__main__':
    main()
