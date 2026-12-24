# SPDX-License-Identifier: MPL-2.0
"""Python packages, with twine and pip."""
import base64
import hashlib
import zipfile

NAME = FORMAT = 'pypi'
CLIENTS = [('pip', ['pip', '--version']), ('twine', ['twine', '--version'])]


def package(name):
    return name


def publish(session, repository, token, name, version, text):
    at = session.directory()
    wheel = at / ('%s-%s-py3-none-any.whl' % (name, version))
    info = '%s-%s.dist-info/' % (name, version)
    files = {name + '/__init__.py': '', name + '/words.txt': text, info + 'METADATA': 'Metadata-Version: 2.1\nName: %s\nVersion: %s\n' % (name, version),
             info + 'WHEEL': 'Wheel-Version: 1.0\nGenerator: cratectl-conformance\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    record = ''.join('%s,sha256=%s,%d\n' % (p, base64.urlsafe_b64encode(hashlib.sha256(t.encode()).digest()).rstrip(b'=').decode(), len(t.encode())) for p, t in files.items())
    with zipfile.ZipFile(wheel, 'w') as archive:
        for path, content in {**files, info + 'RECORD': record + info + 'RECORD,,\n'}.items():
            archive.writestr(path, content)
    session.run([session.client('twine'), 'upload', '--non-interactive', '--disable-progress-bar', wheel], at, {
        'TWINE_REPOSITORY_URL': '%s/pypi/%s/' % (session.url, repository), 'TWINE_USERNAME': 'token', 'TWINE_PASSWORD': token, **({'TWINE_CERT': session.ca_file} if session.ca_file else {})})


def fetch(session, repository, token, name, version):
    at = session.directory()
    index = '%s://token:%s@%s/pypi/%s/simple/' % (session.url.split(':', 1)[0], token, session.host, repository)
    session.run([session.client('pip'), 'install', '--no-cache-dir', '--no-deps', '--no-compile', '--only-binary', ':all:', '--target', at / 'got', '%s==%s' % (name, version)], at, {
        'PIP_INDEX_URL': index, 'PIP_CONFIG_FILE': '/dev/null', 'PIP_DISABLE_PIP_VERSION_CHECK': 1, 'PIP_NO_INPUT': 1, 'PIP_RETRIES': 0, **({'PIP_CERT': session.ca_file} if session.ca_file else {})})
    return (at / 'got' / name / 'words.txt').read_text()


def governs(path, name, version):
    return path.endswith('.whl') and name in path and '-%s-' % version in path
