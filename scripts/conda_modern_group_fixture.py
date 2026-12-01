# SPDX-License-Identifier: BUSL-1.1
"""Install a modern Conda graph through two governed group members."""

from dataclasses import replace
import hashlib
import json
import re

from conda_modern_fixture import modern_packages

GROUP = 'cratectl-conda-modern-group-stock'
FIRST = 'cratectl-conda-modern-group-first'
LOWER = 'cratectl-conda-modern-group-lower'
CHECKS = (
    'modern group discovery requires endpoint and member grants',
    'unreviewed modern group members stay hidden from both platform indexes',
    'current modern group metadata selects exact archives from separate owners',
    'stock micromamba downloads both modern archives through one pinned group channel',
    'fresh stock micromamba installs both exact modern group archives after restart',
    'current review denial invalidates the pinned group channel without lower-owner fallback',
    'fresh stock micromamba refuses the modern group graph after owning digest denial',
)


def group_modern_packages(native):
    app, dependency = modern_packages(native)[:2]
    collision = replace(app, modern=False, payload=b'Owned lower modern-group collision bytes.\n')
    return app, dependency, collision


def evaluate_conda_modern_group(native, authority, request, api, consume, restart):
    app, dependency, collision = group_modern_packages(native)
    packages = (app, dependency, collision)
    contents = {package: package.archive() for package in packages}
    digests = {package: hashlib.sha256(contents[package]).hexdigest() for package in packages}
    management = '/api/v1/repositories/'
    root = f'{authority}/conda/{GROUP}/'
    checks = []

    def check(label, condition):
        if not condition:
            raise ValueError(label)
        checks.append(label)

    def get(path):
        return request(path, repository=GROUP)

    def catalog(subdir):
        code, body, _ = get(subdir + '/repodata.json')
        if code != 200:
            raise ValueError(f'modern group repodata returned {code}')
        index = json.loads(body)
        return ({name: row['sha256'] for name, row in index['packages'].items()},
                {name: row['sha256'] for name, row in index['packages.conda'].items()})

    def snapshot():
        code, body, _ = get('snapshot.json')
        if code != 200:
            raise ValueError(f'modern group snapshot returned {code}')
        record = json.loads(body)
        digest = record['sha256']
        if not re.fullmatch('[a-f0-9]{64}', digest) or record['channel'] != root + 'snapshots/' + digest + '/':
            raise ValueError('modern group advertised an invalid channel')
        return digest, record['channel']

    def grant(repository, allowed=True):
        api('modern-group-grant-' + repository + '-' + str(allowed),
            management + repository + '/grants', 'PUT',
            {'actor': 'cratectl-reader', 'read': allowed, 'write': False})

    def publish(repository, package):
        if request(package.path, 'admin', 'PUT', contents[package], repository=repository) != (
                201, b'', digests[package]):
            raise ValueError('modern group publication changed exact package bytes')

    def decide(repository, package, decision):
        api('modern-group-review-' + repository + '-' + digests[package][:16] + '-' + decision,
            management + repository + '/decisions', 'PUT',
            {'path': package.path, 'digest': digests[package], 'decision': decision})

    for repository in (FIRST, LOWER):
        api('modern-group-create-' + repository, management.rstrip('/'), 'POST',
            {'name': repository, 'format': 'conda', 'access': 'restricted', 'require_review': True})
    api('modern-group-create', management.rstrip('/'), 'POST',
        {'name': GROUP, 'format': 'conda', 'mode': 'group', 'access': 'restricted', 'require_review': True,
         'settings': {'members': [FIRST, LOWER]}})
    grant(GROUP)
    grant(LOWER)
    check(CHECKS[0], get('snapshot.json')[0] == 403)
    grant(FIRST)
    publish(FIRST, app)
    publish(LOWER, dependency)
    publish(LOWER, collision)
    check(CHECKS[1], catalog(native) == ({}, {}) and catalog('noarch') == ({}, {}))
    for repository, package in ((FIRST, app), (LOWER, dependency), (LOWER, collision)):
        decide(repository, package, 'allowed')
    selected = {package.path: digests[package] for package in (app, dependency)}
    check(CHECKS[2],
          catalog(native) == ({}, {app.filename: digests[app]})
          and catalog('noarch') == ({}, {dependency.filename: digests[dependency]})
          and get(app.path)[0] == 404)
    digest, channel = snapshot()
    urls = {channel + package.path for package in (app, dependency)}
    check(CHECKS[3],
          consume('modern-group-first', repository=GROUP, graph=(app, dependency),
                  expected_urls=urls, snapshot=digest, download_only=True))
    restart()
    check(CHECKS[4],
          snapshot() == (digest, channel)
          and consume('modern-group-after-restart', repository=GROUP, graph=(app, dependency),
                      expected_urls=urls, snapshot=digest))
    decide(FIRST, app, 'denied')
    next_digest, _ = snapshot()
    check(CHECKS[5],
          catalog(native) == ({}, {}) and get('snapshots/' + digest + '/' + app.path)[0] == 409
          and next_digest != digest and get('snapshots/' + digest + '/' + native + '/repodata.json')[0] == 409)
    check(CHECKS[6],
          consume('modern-group-denied', repository=GROUP, graph=(app, dependency),
                  snapshot=next_digest, expected_failure=True))
    return {'checks': checks, 'selected': selected, 'lower_collision_sha256': digests[collision]}
