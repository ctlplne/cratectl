# SPDX-License-Identifier: BUSL-1.1
"""Fetch the scanner sandbox's pinned Linux analyzers into one directory.

TestScannerSandboxRunsStockAnalyzers (cmd/cratectl, -tags sandbox_tools)
reads CRATECTL_SANDBOX_TOOLS: syft, osv-scanner, gitleaks, node and gosec
executables, a JDK in jdk, a Go toolchain in go, the SpotBugs release in
spotbugs and the find-sec-bugs jar as findsecbugs.jar. Each download is
pinned by SHA-256 from its publisher's checksum list and verified before it
is unpacked; archive members are extracted only beneath the destination,
and links are refused. ESLint is installed separately from
cmd/cratectl/eslint's lockfile without package scripts.

Usage: python3 scripts/ci/sandbox_tools.py ARCH DEST
"""
import hashlib
import http.client
import io
import lzma
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

MAX_DOWNLOAD = 400 << 20

# name: (layout, {arch: (url, sha256)}, member)
# layout is 'binary' (a raw executable), 'tar-binary' (one executable from
# a tar archive), 'tree' (an archive's single top directory), 'zip-tree' or
# 'file' (a file kept as it is).
PINS = {
    'syft': ('tar-binary', {
        'amd64': ('https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz',
                  'ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b'),
        'arm64': ('https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_arm64.tar.gz',
                  '8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6')}, 'syft'),
    'osv-scanner': ('binary', {
        'amd64': ('https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64',
                  'fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8'),
        'arm64': ('https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64',
                  '983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81')}, None),
    'gitleaks': ('tar-binary', {
        'amd64': ('https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz',
                  '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb'),
        'arm64': ('https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz',
                  'e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080')}, 'gitleaks'),
    'gosec': ('tar-binary', {
        'amd64': ('https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz',
                  '3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb'),
        'arm64': ('https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_arm64.tar.gz',
                  '0867994920453070a5d6a713e35921a3058473e5c3bf777fdd5a2d6f95313fda')}, 'gosec'),
    'node': ('tar-binary', {
        'amd64': ('https://nodejs.org/dist/v26.0.0/node-v26.0.0-linux-x64.tar.xz',
                  '345d558514c62622b5c7d1f7b5f2a19c31ab1405d217df49f010c5ea8decc0f4'),
        'arm64': ('https://nodejs.org/dist/v26.0.0/node-v26.0.0-linux-arm64.tar.xz',
                  'f0f94e55142149a4d34634dc3d7e103921d898512dd0cef995ecb62c5ebd3f29')}, 'bin/node'),
    'jdk': ('tree', {
        'amd64': ('https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13_9.tar.gz',
                  'd7f5d5cf865a2902b70ff549b97586a7d3f234e016f041ab447ea740c7d66d1c'),
        'arm64': ('https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk_aarch64_linux_hotspot_21.0.13_9.tar.gz',
                  'e3522e707fc7dbe2a72c30746b1e7068301a0213ecd213d4491f35a14eb55578')}, None),
    'go': ('tree', {
        'amd64': ('https://go.dev/dl/go1.27.5.linux-amd64.tar.gz',
                  '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91'),
        'arm64': ('https://go.dev/dl/go1.27.5.linux-arm64.tar.gz',
                  '6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb')}, None),
    'spotbugs': ('zip-tree', {
        arch: ('https://github.com/spotbugs/spotbugs/releases/download/4.10.5/spotbugs-4.10.5.zip',
               'f8eb9cf4ac8e1b29b3e29567541eef3f30b3bf49ff3880670a7963092cd8a859') for arch in ('amd64', 'arm64')}, None),
    'findsecbugs.jar': ('file', {
        arch: ('https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/1.14.0/findsecbugs-plugin-1.14.0.jar',
               '6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8') for arch in ('amd64', 'arm64')}, None),
}


# Maven Central refuses shared CI runners with HTTP 429. Google's mirror, which
# the rest of CI uses too, holds the same files.
CENTRAL = 'https://repo1.maven.org/maven2/'
CENTRAL_MIRROR = 'https://maven-central.storage-download.googleapis.com/maven2/'
PAUSES = (5, 20)


def _download(url, opener):
    """Try the publisher, then the mirror if there is one, three times with
    pauses. Only a refusal or a broken transfer is tried again; bytes that
    arrive are judged by their digest, never fetched anew."""
    sources = [url]
    if url.startswith(CENTRAL):
        sources.append(CENTRAL_MIRROR + url.removeprefix(CENTRAL))
    for pause in (*PAUSES, None):
        for source in sources:
            try:
                with opener(source, timeout=300) as response:
                    return response.read(MAX_DOWNLOAD + 1)
            except urllib.error.HTTPError as error:
                if error.code != 429 and error.code < 500:
                    raise
                failure = error
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead) as error:
                failure = error
            print('%s: %s' % (source, failure), file=sys.stderr)
        if pause is not None:
            time.sleep(pause)
    raise failure


def fetch(url, sha256, opener=urllib.request.urlopen):
    """Download url within MAX_DOWNLOAD bytes and return it only when its
    SHA-256 is the pinned one."""
    if not url.startswith('https://'):
        raise ValueError('only HTTPS downloads are pinned: ' + url)
    data = _download(url, opener)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError('download exceeds its budget: ' + url)
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        raise ValueError('SHA-256 mismatch for %s: got %s, pinned %s' % (url, got, sha256))
    return data


def _safe(dest, name):
    target = os.path.realpath(os.path.join(dest, name))
    root = os.path.realpath(dest)
    if os.path.isabs(name) or not (target == root or target.startswith(root + os.sep)):
        raise ValueError('archive member escapes its destination: ' + name)
    return target


def _tar(data):
    if data[:6] == b'\xfd7zXZ\x00':
        data = lzma.decompress(data)
    return tarfile.open(fileobj=io.BytesIO(data), mode='r:*')


def unpack_tree(data, dest, zipped=False):
    """Extract an archive whose members share one top directory into dest,
    dropping that directory; links and special files are refused."""
    os.makedirs(dest)
    if zipped:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = [i.filename for i in archive.infolist()]
            top = {n.split('/', 1)[0] for n in names}
            if len(top) != 1:
                raise ValueError('the archive has no single top directory')
            for info in archive.infolist():
                rest = info.filename.split('/', 1)[1] if '/' in info.filename else ''
                if not rest:
                    continue
                if (info.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                    raise ValueError('archive link refused: ' + info.filename)
                target = _safe(dest, rest)
                if info.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with archive.open(info) as source, open(target, 'wb') as out:
                    shutil.copyfileobj(source, out)
                mode = (info.external_attr >> 16) & 0o777
                os.chmod(target, mode or 0o644)
        return
    with _tar(data) as archive:
        members = archive.getmembers()
        top = {m.name.lstrip('./').split('/', 1)[0] for m in members if m.name.lstrip('./')}
        if len(top) != 1:
            raise ValueError('the archive has no single top directory')
        for m in members:
            name = m.name.lstrip('./')
            rest = name.split('/', 1)[1] if '/' in name else ''
            if not rest:
                continue
            target = _safe(dest, rest)
            if m.isdir():
                os.makedirs(target, exist_ok=True)
            elif m.isfile():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with archive.extractfile(m) as source, open(target, 'wb') as out:
                    shutil.copyfileobj(source, out)
                os.chmod(target, m.mode & 0o755 | 0o400)
            elif m.issym():
                # JDK and Go archives carry relative links within themselves.
                link = os.path.normpath(os.path.join(os.path.dirname(rest), m.linkname))
                if os.path.isabs(m.linkname) or link.startswith('..'):
                    raise ValueError('archive link escapes its destination: ' + m.name)
                _safe(dest, link)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.symlink(m.linkname, target)
            else:
                raise ValueError('archive member type refused: ' + m.name)


def unpack_binary(data, member, target):
    """Write one regular file member of a tar archive as an executable."""
    with _tar(data) as archive:
        for m in archive.getmembers():
            name = m.name.lstrip('./')
            if name == member or name.endswith('/' + member):
                if not m.isfile():
                    raise ValueError('the member is not a regular file: ' + m.name)
                with archive.extractfile(m) as source, open(target, 'wb') as out:
                    shutil.copyfileobj(source, out)
                os.chmod(target, 0o755)
                return
    raise ValueError('archive member missing: ' + member)


def install(arch, dest, opener=urllib.request.urlopen):
    if arch not in ('amd64', 'arm64'):
        raise ValueError('unsupported architecture: ' + arch)
    os.makedirs(dest, exist_ok=True)
    for name, (layout, sources, member) in PINS.items():
        url, sha256 = sources[arch]
        target = os.path.join(dest, name)
        if os.path.lexists(target):
            raise ValueError('destination already holds ' + name)
        data = fetch(url, sha256, opener)
        if layout == 'binary':
            with open(target, 'wb') as out:
                out.write(data)
            os.chmod(target, 0o755)
        elif layout == 'tar-binary':
            unpack_binary(data, member, target)
        elif layout == 'tree':
            unpack_tree(data, target)
        elif layout == 'zip-tree':
            unpack_tree(data, target, zipped=True)
        elif layout == 'file':
            with open(target, 'wb') as out:
                out.write(data)
        else:
            raise ValueError('unknown layout ' + layout)
        print('%s: %s verified (sha256 %s)' % (name, url.rsplit('/', 1)[1], sha256))


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__.strip().splitlines()[-1])
    arch, dest = argv[1], argv[2]
    staging = tempfile.mkdtemp(prefix='.sandbox-tools-', dir=os.path.dirname(os.path.abspath(dest)) or '.')
    try:
        install(arch, staging)
        os.rename(staging, dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


if __name__ == '__main__':
    main(sys.argv)
