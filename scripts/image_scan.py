#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Scan cratectl's shipped container images with a pinned Trivy (QUAL.IMAGE-SCAN).

Builds the evaluation image (deploy/compose/Dockerfile) for linux/amd64 and
linux/arm64 from freshly cross-compiled candidate binaries, saves each, and
scans the saved archives and the pinned PostgreSQL image the compose stack
runs with Trivy for vulnerabilities and secrets. The report records Trivy's
version, its vulnerability database age, every scanned input's digest and
the native findings. It fails when cratectl's own binaries carry a HIGH or
CRITICAL vulnerability that has a fix; base-image findings are reported for
the operator. Built images and archives are removed afterwards.

Usage: python3 scripts/image_scan.py --trivy PATH --output REPORT.json
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / 'deploy/compose/Dockerfile'


def run(argv, **kw):
    return subprocess.run(argv, check=True, capture_output=True, text=True, **kw)


def postgres_image():
    text = DOCKERFILE.read_text()
    return re.search(r'ARG POSTGRES_IMAGE=(\S+)', text).group(1)


def summarize(report):
    counts, own, targets = {}, [], {}
    for result in report.get('Results') or []:
        target, kind = result.get('Target', ''), result.get('Type', '')
        if target.startswith('usr/local/bin/'):
            targets[target] = {'type': kind, 'packages': len(result.get('Packages') or [])}
        for v in result.get('Vulnerabilities') or []:
            sev = v.get('Severity', 'UNKNOWN')
            counts[sev] = counts.get(sev, 0) + 1
            if target.startswith('usr/local/bin/'):
                own.append({'target': target, 'type': kind, 'id': v.get('VulnerabilityID'), 'package': v.get('PkgName'),
                            'installed': v.get('InstalledVersion'), 'fixed': v.get('FixedVersion', ''), 'severity': sev})
        for s in result.get('Secrets') or []:
            counts['SECRET'] = counts.get('SECRET', 0) + 1
            own.append({'target': target, 'type': 'secret', 'id': s.get('RuleID'), 'severity': s.get('Severity')})
    return counts, own, targets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--trivy', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    trivy = pathlib.Path(args.trivy).resolve()
    cache = ROOT / '.cache/cratectl-trivy-cache'
    go = ROOT / '.cache/go/bin/go'
    env = dict(os.environ, GOMODCACHE=str(ROOT / '.cache/go-mod'), GOCACHE=str(ROOT / '.cache/go-build'), GOTOOLCHAIN='local', CGO_ENABLED='0')
    candidate = run(['git', 'rev-parse', 'HEAD'], cwd=ROOT).stdout.strip()
    version = json.loads(run([str(trivy), 'version', '--format', 'json', '--cache-dir', str(cache)]).stdout)
    report = {'candidate': candidate, 'trivy': version.get('Version'), 'scanned_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'inputs': [], 'policy':
              'fail on HIGH or CRITICAL vulnerabilities with an available fix in cratectl binaries; report base-image findings', 'failures': []}
    work = pathlib.Path(tempfile.mkdtemp(prefix='cratectl-image-scan-'))
    built = []
    try:
        for arch in ('amd64', 'arm64'):
            context = work / arch
            context.mkdir()
            for binary in ('cratectld', 'cratectl'):
                run([str(go), 'build', '-trimpath', '-o', str(context / binary), './cmd/' + binary], cwd=ROOT, env=dict(env, GOOS='linux', GOARCH=arch))
            tag = f'cratectl-image-scan:{arch}-{candidate[:7]}'
            run(['docker', 'build', '--quiet', '--platform', 'linux/' + arch, '-t', tag, '-f', str(DOCKERFILE), str(context)])
            built.append(tag)
            archive = work / f'{arch}.tar'
            run(['docker', 'save', '-o', str(archive), tag])
            image_id = run(['docker', 'image', 'inspect', tag, '--format', '{{.Id}}']).stdout.strip()
            scan = json.loads(run([str(trivy), 'image', '--input', str(archive), '--format', 'json', '--scanners', 'vuln,secret', '--list-all-pkgs', '--cache-dir', str(cache), '--quiet']).stdout)
            counts, own, targets = summarize(scan)
            # An empty result is clean only when Trivy analyzed both binaries.
            for binary in ('usr/local/bin/cratectld', 'usr/local/bin/cratectl'):
                if targets.get(binary, {}).get('type') != 'gobinary' or targets[binary]['packages'] < 2:
                    report['failures'].append(f'linux/{arch}: Trivy did not analyze {binary} as a Go binary; an unanalyzed binary is not clean')
            report['inputs'].append({'image': f'cratectl evaluation image linux/{arch}', 'image_id': image_id,
                                     'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(), 'analyzed_targets': targets, 'counts': counts, 'cratectl_findings': own})
            for f in own:
                if f['type'] == 'secret' or (f['severity'] in ('HIGH', 'CRITICAL') and f.get('fixed')):
                    report['failures'].append(f'linux/{arch}: {f}')
        base = postgres_image()
        scan = json.loads(run([str(trivy), 'image', base, '--format', 'json', '--scanners', 'vuln,secret', '--cache-dir', str(cache), '--quiet']).stdout)
        counts, _, _ = summarize(scan)
        fixable = sorted({(v.get('VulnerabilityID'), v.get('PkgName'), v.get('Severity')) for r in scan.get('Results') or [] for v in r.get('Vulnerabilities') or []
                          if v.get('Severity') in ('HIGH', 'CRITICAL') and v.get('FixedVersion')})
        report['inputs'].append({'image': base, 'role': 'compose PostgreSQL and CA source for the evaluation image', 'counts': counts,
                                 'high_or_critical_with_fix': [list(x) for x in fixable]})
        db = version.get('VulnerabilityDB') or {}
        report['vulnerability_db'] = {'updated_at': db.get('UpdatedAt'), 'next_update': db.get('NextUpdate'), 'downloaded_at': db.get('DownloadedAt')}
        if not report['vulnerability_db']['updated_at']:
            report['vulnerability_db'] = json.loads(run([str(trivy), 'version', '--format', 'json', '--cache-dir', str(cache)]).stdout).get('VulnerabilityDB')
    finally:
        for tag in built:
            subprocess.run(['docker', 'rmi', '--force', tag], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    pathlib.Path(args.output).write_text(json.dumps(report, indent=1) + '\n')
    print(json.dumps({'failures': len(report['failures']), 'inputs': [{k: i[k] for k in ('image', 'counts')} for i in report['inputs']]}, indent=1))
    for failure in report['failures']:
        print('image finding:', failure)
    if report['failures']:
        return 1
    print('PASS: cratectl images for linux/amd64 and linux/arm64 have no fixable high or critical vulnerability and no secret; the PostgreSQL image is reported')
    return 0


if __name__ == '__main__':
    sys.exit(main())
