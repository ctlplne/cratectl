# SPDX-License-Identifier: MPL-2.0
"""Go modules, with the go command. It has no publication, so the suite uploads
the module itself."""
import io
import urllib.parse
import zipfile

from conformance import NotApplicable, Refused

NAME = FORMAT = 'go'
CLIENTS = [('go', ['go', 'version'])]


def requires(session):
    if not session.secure:
        raise NotApplicable('the go command sends no credential over plain HTTP')


def package(name):
    return 'conformance.example/' + name


def publish(session, repository, token, name, version, text):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, 'w') as archive:
        for path, content in {'go.mod': 'module %s\n\ngo 1.21\n' % name, 'words.txt': text}.items():
            archive.writestr('%s@v%s/%s' % (name, version, path), content)
    code, answer = session.http('PUT', '/go/%s/%s/@v/v%s.zip' % (repository, name, version), token, raw.getvalue(), {'X-Cratectl-Module-Time': '2026-01-01T00:00:00Z'})
    if code // 100 != 2:
        raise Refused('%d %s' % (code, answer[:500].decode(errors='replace')))


def fetch(session, repository, token, name, version):
    at = session.directory()
    (at / 'netrc').write_text('machine %s login token password %s\nmachine %s login token password %s\n' % (session.host, token, urllib.parse.urlsplit(session.url).hostname, token))
    (at / 'go.mod').write_text('module consumer.example/app\n\ngo 1.21\n')
    session.run([session.client('go'), 'mod', 'download', '%s@v%s' % (name, version)], at, {
        'GOENV': 'off', 'GOWORK': 'off', 'GOFLAGS': '-modcacherw', 'GOTOOLCHAIN': 'local', 'GOTELEMETRY': 'off', 'GOPROXY': '%s/go/%s' % (session.url, repository), 'GONOPROXY': 'none',
        'GOSUMDB': 'off', 'GOVCS': '*:off', 'GOAUTH': 'netrc', 'NETRC': at / 'netrc', 'GOMODCACHE': at / 'modules', 'GOPATH': at / 'gopath', 'GOCACHE': at / 'cache',
        **({'SSL_CERT_FILE': session.ca_file} if session.ca_file else {})})
    return (at / 'modules' / ('%s@v%s' % (name, version)) / 'words.txt').read_text()


def governs(path, name, version):
    return path == '%s/@v/v%s.zip' % (name, version)
