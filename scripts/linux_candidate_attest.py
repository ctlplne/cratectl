#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Scan Linux candidate archives for known vulnerabilities and attest their
SLSA provenance with pinned, stock tools.

For each cratectl-linux-ARCH.tar.gz in a candidate directory this extracts the
binaries (data only), catalogs their Go modules with syft, scans the catalog
offline with osv-scanner against an OSV Go database, writes a SLSA v1
provenance predicate binding the archive digest to its source commit and
toolchain, attests it with cosign under the given key (or an ephemeral key)
without public transparency services, and verifies the attestation. A report
records every finding; findings are reported, not hidden.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

SIGNING_CONFIG = {'mediaType': 'application/vnd.dev.sigstore.signingconfig.v0.2+json', 'caUrls': [], 'oidcUrls': [], 'rekorTlogUrls': [], 'tsaUrls': [],
                  'rekorTlogConfig': {'selector': 'ANY'}, 'tsaConfig': {'selector': 'ANY'}}


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def normalize_stdlib(document):
    """syft reports the Go standard library as go1.N.P; OSV ranges use 1.N.P,
    and an unparsed version would match every advisory ever published."""
    changed = False
    for component in document.get('components', []):
        if component.get('name') == 'stdlib' and component.get('version', '').startswith('go'):
            component['version'] = component['version'][2:]
            component['purl'] = component.get('purl', '').replace('@go', '@', 1)
            changed = True
    return changed


def findings_of(scanned):
    out = []
    for result in scanned.get('results', []):
        for package in result.get('packages', []):
            for group in package.get('groups', []):
                out.append({'id': group['ids'][0], 'aliases': group.get('aliases', []), 'package': package['package']['name'],
                            'version': package['package']['version'], 'max_severity': group.get('max_severity', '')})
    return out


def run(argv, env, cwd, accept=(0,)):
    p = subprocess.run([str(a) for a in argv], env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
    if p.returncode not in accept:
        raise RuntimeError(f'{Path(str(argv[0])).name} failed ({p.returncode}): {p.stderr.decode()[-400:]}')
    return p.stdout.decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate-dir', type=Path, required=True)
    parser.add_argument('--candidate', required=True, help='source commit the archives were built from')
    parser.add_argument('--syft', type=Path, required=True)
    parser.add_argument('--osv-scanner', type=Path, required=True)
    parser.add_argument('--osv-go-db', type=Path, required=True, help='OSV Go database archive (all.zip)')
    parser.add_argument('--cosign', type=Path, required=True)
    parser.add_argument('--key', type=Path, help='cosign private key; an ephemeral key is generated when omitted')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    # The tools run in a private working directory, so every path they are
    # given must be absolute.
    for name in ('candidate_dir', 'syft', 'osv_scanner', 'osv_go_db', 'cosign', 'key', 'output'):
        if getattr(args, name) is not None:
            setattr(args, name, getattr(args, name).absolute())
    archives = sorted(args.candidate_dir.glob('cratectl-linux-*.tar.gz'))
    if not archives or not zipfile.is_zipfile(args.osv_go_db):
        parser.error('no candidate archives or no OSV Go database')
    report = {'candidate': args.candidate, 'generated_at': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
              'tools': {}, 'osv_go_db_sha256': digest(args.osv_go_db), 'archives': []}
    with tempfile.TemporaryDirectory(prefix='cratectl-attest-') as folder:
        work = Path(folder)
        home = work / 'home'
        home.mkdir()
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(home), 'SYFT_CHECK_FOR_APP_UPDATE': 'false', 'COSIGN_PASSWORD': '', 'COSIGN_YES': 'true',
               'SIGSTORE_NO_CACHE': 'true', 'TUF_ROOT': str(work / 'tuf'), 'TMPDIR': str(work)}
        report['tools'] = {'syft': run([args.syft, 'version'], env, work).splitlines()[1].split()[-1],
                           'osv-scanner': run([args.osv_scanner, '--version'], env, work).splitlines()[0].split()[-1],
                           'cosign': [line.split()[-1] for line in run([args.cosign, 'version'], env, work).splitlines() if line.startswith('GitVersion')][0]}
        database = work / 'db' / 'osv-scalibr' / 'Go'
        database.mkdir(parents=True)
        shutil.copyfile(args.osv_go_db, database / 'all.zip')
        key = args.key
        if key is None:
            run([args.cosign, 'generate-key-pair'], env, work)
            key = work / 'cosign.key'
        public = work / 'cosign.pub'
        if args.key is not None:
            public.write_text(run([args.cosign, 'public-key', '--key', key], env, work))
        signing = work / 'signing-config.json'
        signing.write_text(json.dumps(SIGNING_CONFIG))
        sdk = run(['go', 'version'], {**env, 'PATH': os.environ.get('PATH', '')}, work).split()[2] if shutil.which('go') else 'pinned in go.mod'
        # Positive control: an outdated standard library must yield findings,
        # or an empty result would not show the scan works.
        control = work / 'control.cdx.json'
        control.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
                                       'components': [{'type': 'library', 'name': 'stdlib', 'version': '1.20.0', 'purl': 'pkg:golang/stdlib@1.20.0'}]}))
        controlled = run([args.osv_scanner, 'scan', 'source', '--offline', '--offline-vulnerabilities', '--format', 'json', '--lockfile', control],
                         {**env, 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(work / 'db')}, work, accept=(0, 1))
        report['positive_control_findings'] = len(findings_of(json.loads(controlled)))
        if report['positive_control_findings'] == 0:
            raise SystemExit('the vulnerability scan did not detect the outdated control; no clean result is claimed')
        for archive in archives:
            extracted = work / archive.name.removesuffix('.tar.gz')
            extracted.mkdir()
            with tarfile.open(archive) as tar:
                tar.extractall(extracted, filter='data')
            sbom = work / (archive.name + '.cdx.json')
            run([args.syft, 'scan', 'dir:' + str(extracted), '-o', 'cyclonedx-json=' + str(sbom)], env, work)
            document = json.loads(sbom.read_text())
            components = document.get('components', [])
            if normalize_stdlib(document):
                report['normalized'] = 'stdlib version go1.N.P scanned as 1.N.P'
            sbom.write_text(json.dumps(document))
            scanned = run([args.osv_scanner, 'scan', 'source', '--offline', '--offline-vulnerabilities', '--format', 'json', '--lockfile', sbom],
                          {**env, 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(work / 'db')}, work, accept=(0, 1))
            findings = findings_of(json.loads(scanned))
            archive_digest = digest(archive)
            predicate = work / (archive.name + '.provenance.json')
            predicate.write_text(json.dumps({
                'buildDefinition': {'buildType': 'https://ctlplne.dev/cratectl/package-linux/v1',
                                    'externalParameters': {'source': {'commit': args.candidate}, 'archive': archive.name},
                                    'resolvedDependencies': [{'uri': 'git+https://github.com/ctlplne/cratectl@' + args.candidate, 'digest': {'gitCommit': args.candidate}}]},
                'runDetails': {'builder': {'id': 'https://ctlplne.dev/cratectl/local-qualification'}, 'metadata': {'finishedOn': report['generated_at']},
                               'byproducts': [{'name': 'sbom', 'digest': {'sha256': digest(sbom)}}]}}))
            bundle = work / (archive.name + '.sigstore.json')
            run([args.cosign, 'attest-blob', '--key', key, '--signing-config', signing, '--type', 'slsaprovenance1', '--predicate', predicate, '--bundle', bundle, '--yes', archive], env, work)
            run([args.cosign, 'verify-blob-attestation', '--key', public, '--insecure-ignore-tlog', '--type', 'slsaprovenance1', '--bundle', bundle, archive], env, work)
            # The same attestation must not verify for different bytes.
            tampered = work / (archive.name + '.tampered')
            tampered.write_bytes(archive.read_bytes() + b'\0')
            refused = subprocess.run([str(args.cosign), 'verify-blob-attestation', '--key', str(public), '--insecure-ignore-tlog', '--type', 'slsaprovenance1',
                                      '--bundle', str(bundle), str(tampered)], env=env, cwd=work, capture_output=True, timeout=120).returncode != 0
            report['archives'].append({'archive': archive.name, 'sha256': archive_digest, 'sbom_components': len(components), 'go_modules': sum(1 for c in components if c.get('purl', '').startswith('pkg:golang/')),
                                       'findings': findings, 'provenance_verified': True, 'tampered_archive_refused': refused, 'provenance_bundle_sha256': digest(bundle)})
    report['ephemeral_key'] = args.key is None
    args.output.write_text(json.dumps(report, indent=1) + '\n')
    print(json.dumps({'archives': len(report['archives']), 'findings': sum(len(a['findings']) for a in report['archives']),
                      'provenance_verified': all(a['provenance_verified'] and a['tampered_archive_refused'] for a in report['archives'])}))


if __name__ == '__main__':
    main()
