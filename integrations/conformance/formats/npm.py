# SPDX-License-Identifier: MPL-2.0
"""npm packages, with npm."""
import json

NAME = FORMAT = 'npm'
CLIENTS = [('npm', ['npm', '--version']), ('node', ['node', '--version'])]


def package(name):
    return name


def _npm(session, repository, token, at, *arguments):
    address = '%s/npm/%s/' % (session.url, repository)
    (at / 'npmrc').write_text('registry=%s\n%s:_authToken=%s\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n%s' % (
        address, address.split(':', 1)[1], token, 'cafile=%s\n' % session.ca_file if session.ca_file else ''))
    session.run([session.client('npm'), *arguments, '--userconfig', at / 'npmrc', '--cache', at / 'cache', '--ignore-scripts'], at)


def publish(session, repository, token, name, version, text):
    at = session.directory()
    (at / 'package').mkdir()
    (at / 'package/package.json').write_text(json.dumps({'name': name, 'version': version, 'license': 'MIT', 'files': ['words.txt']}))
    (at / 'package/words.txt').write_text(text)
    # A tag of its own keeps npm from refusing an older version by itself.
    _npm(session, repository, token, at, 'publish', at / 'package', '--tag', 'conformance-' + version.replace('.', '-'))


def fetch(session, repository, token, name, version):
    at = session.directory()
    (at / 'package.json').write_text('{"name": "consumer", "version": "1.0.0"}')
    _npm(session, repository, token, at, 'install', '%s@%s' % (name, version))
    return (at / 'node_modules' / name / 'words.txt').read_text()


def governs(path, name, version):
    return path.endswith('.tgz') and name in path and version in path
