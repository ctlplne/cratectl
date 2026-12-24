# SPDX-License-Identifier: MPL-2.0
"""Container registry artifacts, with ORAS."""
NAME = FORMAT = 'oci'
CLIENTS = [('oras', ['oras', 'version'])]
MUTABLE = 'an image tag may be moved; its digests cannot change'
_digests = {}


def package(name):
    return name


def _oras(session, token, at, command, *arguments):
    where = ['--registry-config', at / 'registry.json', *(['--ca-file', session.ca_file] if session.ca_file else []), *([] if session.secure else ['--plain-http'])]
    session.run([session.client('oras'), 'login', session.host, '--username', 'token', '--password-stdin', *where], at, stdin=token)
    return session.run([session.client('oras'), command, *arguments, *where], at)


def _image(session, repository, name, version):
    return '%s/%s/conformance/%s:%s' % (session.host, repository, name, version)


def publish(session, repository, token, name, version, text):
    at = session.directory()
    (at / 'words.txt').write_text(text)
    printed = _oras(session, token, at, 'push', _image(session, repository, name, version), 'words.txt:application/octet-stream')
    # The list of artifacts names a manifest by its digest, not by its tag.
    _digests[name, version] = printed.rsplit('Digest: sha256:', 1)[1][:64]


def fetch(session, repository, token, name, version):
    at = session.directory()
    _oras(session, token, at, 'pull', _image(session, repository, name, version), '--output', at / 'got')
    return (at / 'got/words.txt').read_text()


def governs(path, name, version):
    return path.endswith('/manifests/sha256:' + _digests.get((name, version), 'unknown'))
