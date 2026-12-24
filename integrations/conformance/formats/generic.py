# SPDX-License-Identifier: MPL-2.0
"""Plain files, with curl."""
NAME = FORMAT = 'generic'
CLIENTS = [('curl', ['curl', '--version'])]


def package(name):
    return name


def _path(name, version):
    return '%s/%s/%s.txt' % (name, version, name)


def _curl(session, token, *arguments):
    at = session.directory()
    (at / 'header').write_text('Authorization: Bearer %s\n' % token)
    trust = ['--cacert', session.ca_file] if session.ca_file else []
    return session.run([session.client('curl'), '--disable', '--silent', '--show-error', '--fail-with-body', *trust, '--header', '@header', *arguments], at)


def publish(session, repository, token, name, version, text):
    at = session.directory() / 'file'
    at.write_text(text)
    _curl(session, token, '--upload-file', at, '%s/r/%s/%s' % (session.url, repository, _path(name, version)))


def fetch(session, repository, token, name, version):
    return _curl(session, token, '%s/r/%s/%s' % (session.url, repository, _path(name, version)))


def governs(path, name, version):
    return path == _path(name, version)
