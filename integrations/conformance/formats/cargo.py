# SPDX-License-Identifier: MPL-2.0
"""Rust crates, with Cargo."""
import io
import json
import tarfile

from conformance import NotApplicable

NAME = FORMAT = 'cargo'
CLIENTS = [('cargo', ['cargo', '--version'])]


def requires(session):
    if not session.secure:
        raise NotApplicable('cratectl serves Cargo over HTTPS only')


def package(name):
    return name


def _cargo(session, repository, token, at, manifest, source, *arguments):
    (at / 'src').mkdir()
    (at / 'Cargo.toml').write_text(manifest)
    (at / 'src/lib.rs').write_text(source)
    home = at / 'cargo-home'
    home.mkdir()
    (home / 'config.toml').write_text('[registry]\nglobal-credential-providers = ["cargo:token"]\n[registries.cratectl]\nindex = %s\n' % json.dumps('sparse+%s/cargo/%s/index/' % (session.url, repository)))
    session.run([session.client('cargo'), *arguments], at, {
        'CARGO_HOME': home, 'CARGO_REGISTRIES_CRATECTL_TOKEN': token, 'CARGO_TERM_COLOR': 'never', 'CARGO_NET_RETRY': 0, **({'CARGO_HTTP_CAINFO': session.ca_file} if session.ca_file else {})})
    return home


def _manifest(name, version, rest=''):
    return '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\nlicense = "MIT"\ndescription = "cratectl conformance"\n%s' % (name, version, rest)


def publish(session, repository, token, name, version, text):
    _cargo(session, repository, token, session.directory(), _manifest(name, version), '// ' + text, 'publish', '--registry', 'cratectl', '--allow-dirty', '--no-verify')


def fetch(session, repository, token, name, version):
    at = session.directory()
    home = _cargo(session, repository, token, at, _manifest('consumer', '1.0.0', '[dependencies]\n%s = { version = "=%s", registry = "cratectl" }\n' % (name, version)), '', 'fetch')
    crate, = (home / 'registry/cache').glob('*/%s-%s.crate' % (name, version))
    with tarfile.open(fileobj=io.BytesIO(crate.read_bytes())) as archive:
        return archive.extractfile('%s-%s/src/lib.rs' % (name, version)).read().decode().removeprefix('// ')


def governs(path, name, version):
    return path.endswith('.crate') and name in path and version in path
