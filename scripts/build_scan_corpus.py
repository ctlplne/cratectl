#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Build the labeled vulnerability-matching corpus (SEC.CORPUS-FP-FN).

Labels come from GitHub's reviewed security advisories through the public
REST API, a curation independent of the osv.dev archives the scanner reads.
For each advisory affecting exactly one package, the corpus records two
cases: a version the advisory's own range names as vulnerable (an inclusive
bound, ">= X" or "<= X" or "= X") is expected to be reported, and the first
patched version is expected not to be reported for that advisory.

Selection is deterministic: per ecosystem, reviewed advisories published in
the window, oldest first, the first PER_ECOSYSTEM usable ones. The GitHub
Advisory Database is CC-BY-4.0 licensed; each case cites its advisory.

Usage: python3 -I scripts/build_scan_corpus.py OUTPUT.json [--window FROM..TO --name NAME]

The default window and name rebuild the first corpus, 2025-H1.
"""
import json
import re
import sys
import urllib.parse
import urllib.request

WINDOW = ('2025-01-01', '2025-06-30')
PER_ECOSYSTEM = 8
ECOSYSTEMS = {
    # GitHub ecosystem: (OSV ecosystem, purl type)
    'npm': ('npm', 'npm'),
    'pip': ('PyPI', 'pypi'),
    'go': ('Go', 'golang'),
    'maven': ('Maven', 'maven'),
    'rubygems': ('RubyGems', 'gem'),
    'nuget': ('NuGet', 'nuget'),
    'rust': ('crates.io', 'cargo'),
    'composer': ('Packagist', 'composer'),
}
VERSION = re.compile(r'^v?[0-9][0-9A-Za-z.+-]{0,63}$')


def fetch(ecosystem, window=WINDOW):
    query = urllib.parse.urlencode({'ecosystem': ecosystem, 'type': 'reviewed', 'published': window[0] + '..' + window[1],
                                    'per_page': 100, 'sort': 'published', 'direction': 'asc'})
    request = urllib.request.Request('https://api.github.com/advisories?' + query,
                                     headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'cratectl-corpus-builder'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read(8 << 20))


def vulnerable_bound(text):
    """An inclusive bound the advisory itself names as vulnerable."""
    for part in (p.strip() for p in text.split(',')):
        for op in ('>=', '<=', '='):
            if part.startswith(op) and not part.startswith('=<'):
                version = part[len(op):].strip()
                if VERSION.match(version) and version.strip('v.0') != '':
                    return version
    return None


def purl(kind, ecosystem, name, version):
    if kind == 'maven':
        group, _, artifact = name.partition(':')
        return f'pkg:maven/{group}/{artifact}@{version}'
    if kind == 'golang' and not version.startswith('v'):
        version = 'v' + version
    if kind == 'composer':
        return f'pkg:composer/{name}@{version}'
    return f'pkg:{kind}/{name}@{version}'


def main():
    args = sys.argv[1:]
    window, corpus_name = WINDOW, 'github-reviewed-advisories-2025-h1'
    if len(args) == 5 and args[1] == '--window' and args[3] == '--name' and re.fullmatch(r'\d{4}-\d\d-\d\d\.\.\d{4}-\d\d-\d\d', args[2]) \
            and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', args[4]):
        window, corpus_name = tuple(args[2].split('..')), args[4]
    elif len(args) != 1:
        sys.exit(__doc__)
    cases = []
    for github, (ecosystem, kind) in ECOSYSTEMS.items():
        chosen = 0
        for advisory in fetch(github, window):
            if chosen >= PER_ECOSYSTEM:
                break
            vulns = advisory.get('vulnerabilities') or []
            if len(vulns) != 1 or advisory.get('withdrawn_at'):
                continue
            v = vulns[0]
            name, rng, fixed = v['package']['name'], v.get('vulnerable_version_range') or '', v.get('first_patched_version')
            bad = vulnerable_bound(rng)
            if not bad or not fixed or not VERSION.match(fixed) or bad == fixed:
                continue
            ghsa = advisory['ghsa_id']
            aliases = [a for a in [advisory.get('cve_id')] if a]
            base = {'advisory': ghsa, 'aliases': aliases, 'ecosystem': ecosystem, 'package': name, 'range': rng,
                    'source': advisory['html_url'], 'published': advisory['published_at']}
            cases.append({**base, 'id': ghsa + '/vulnerable', 'purl': purl(kind, ecosystem, name, bad), 'version': bad, 'expect': 'present'})
            cases.append({**base, 'id': ghsa + '/patched', 'purl': purl(kind, ecosystem, name, fixed), 'version': fixed, 'expect': 'absent'})
            chosen += 1
    corpus = {'version': 1, 'name': corpus_name,
              'label_source': 'GitHub Advisory Database reviewed advisories via https://api.github.com/advisories (CC-BY-4.0)',
              'selection': f'per ecosystem, reviewed advisories published {window[0]}..{window[1]}, oldest first, first {PER_ECOSYSTEM} affecting one package with an inclusive vulnerable bound and a first patched version',
              'cases': cases}
    with open(args[0], 'w') as f:
        json.dump(corpus, f, indent=1)
        f.write('\n')
    print(len(cases), 'cases')


if __name__ == '__main__':
    main()
