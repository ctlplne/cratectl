#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Pair a verified PostgreSQL 16 physical backup with stopped native cratectl state."""

import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from bounded_client import run_owned_client
from verify_linux_candidate import SHA256, require, unique_members


PROFILE = 'cratectl-cold-physical-snapshot-v1'
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
DIR = READ | os.O_DIRECTORY
MAX_FILE = 1 << 30
MAX_BYTES = 16 << 30
MAX_ENTRIES = 10000
MAX_MANIFEST = 4 << 20
NAME = re.compile(r'[A-Za-z0-9._-]{1,128}')
TENANT = re.compile(r'[a-z][a-z0-9-]{0,62}')
REQUIRED = {'database/PG_VERSION', 'database/backup_manifest', 'installation/runtime.json',
            'installation/ca.crt', 'installation/server.crt', 'installation/server.key',
            'installation/client.json', 'installation/workers.json', 'installation/admin.token',
            'installation/worker.token', 'pagination.key', 'journal-checkpoint.json'}
ROOTS = {'database', 'installation'}
SNAPSHOT = 'snapshot.json'
MIGRATION_18 = '6c60ac3e1228e57b54cdd99397ef4bccfb91cbd942b3437e41a63441b9ad1035'
MIGRATION_19 = '0645615e7c59635cbfd0b9f8ffe610ad91dd4fefabf61ebc216852af64247561'
MIGRATION_20 = 'fa485922e04986add3d506d2906ea83e4984f53e9749b1c9a2f9d0a453b92d3c'
MIGRATION_21 = 'a822ef6f681bb6245faec756478f3fdcb8f7683cc8be4dd67360a65a4d662930'
MIGRATION_22 = '8af1b050e98c780c4f65e2c1835d8b61eef584ff9e809befc90314969e2a5bd4'
MIGRATION_23 = 'b55a00b06ca69c2337936282456eefb7eabced880bb6b9f7e5f847796ff5b470'
RESTORE_SCHEMAS = {18: (MIGRATION_18, 57), 19: (MIGRATION_19, 59), 20: (MIGRATION_20, 60), 21: (MIGRATION_21, 60), 22: (MIGRATION_22, 99), 23: (MIGRATION_23, 102)}
RESTORE_QUERY = """
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='30s';
SET LOCAL row_security=off;
WITH journal AS (
 SELECT c.tenant,c.event_count,h.sequence AS last_sequence,h.hash AS last_hash
 FROM (SELECT tenant,count(*) event_count FROM cratectl.events GROUP BY tenant LIMIT 4097)c
 CROSS JOIN LATERAL (
   SELECT sequence,hash FROM cratectl.events WHERE tenant=c.tenant ORDER BY sequence DESC LIMIT 1
 )h
), references_to_bytes AS (
 SELECT tenant,digest,size FROM cratectl.artifacts
 UNION SELECT tenant,digest,size FROM cratectl.upload_parts
 UNION SELECT tenant,manifest_digest,manifest_size FROM cratectl.artifact_exports
 UNION SELECT i.tenant,i.digest,i.size FROM cratectl.artifact_export_items i
   JOIN cratectl.artifact_exports e ON (e.tenant,e.id)=(i.tenant,i.export_id) WHERE e.state IN ('open','acknowledged')
 UNION SELECT tenant,manifest_digest,manifest_size FROM cratectl.artifact_export_sets
 UNION SELECT tenant,manifest_digest,manifest_size FROM cratectl.artifact_export_set_requirements
 UNION SELECT tenant,main_digest,main_size FROM cratectl.artifact_export_set_requirements
 UNION SELECT tenant,proof_digest,proof_size FROM cratectl.artifact_export_set_requirements
 UNION SELECT tenant,manifest_digest,manifest_size FROM cratectl.artifact_export_set_requirement_sources
 UNION SELECT tenant,mod_digest,mod_size FROM cratectl.artifact_export_set_requirement_sources
 UNION SELECT i.tenant,i.digest,i.size FROM cratectl.artifact_export_set_items i
   JOIN cratectl.artifact_export_sets e ON (e.tenant,e.id)=(i.tenant,i.set_id) WHERE e.state IN ('open','acknowledged')
 LIMIT 10001
), coverage AS (
 SELECT count(*) AS tenant_tables,
        count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity) AS forced,
        count(*) FILTER (WHERE pg_get_userbyid(c.relowner)='cratectl_app') AS runtime_owned
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='cratectl' AND c.relkind IN ('r','p')
 AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='tenant' AND NOT a.attisdropped)
)
SELECT json_build_object(
 'journal',coalesce((SELECT json_agg(journal ORDER BY tenant) FROM journal),'[]'::json),
 'references',coalesce((SELECT json_agg(references_to_bytes) FROM references_to_bytes),'[]'::json),
 'coverage',(SELECT row_to_json(coverage) FROM coverage),
 'schema',(SELECT row_to_json(m) FROM (
   SELECT version,checksum FROM cratectl_private.schema_migrations ORDER BY version DESC LIMIT 1
 )m),
 'runtime_restricted',(SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname='cratectl_app'),
 'runtime_stopped',NOT EXISTS (
   SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='cratectl_app'
 )
);
COMMIT;
"""


def private_directory(fd):
    info = os.fstat(fd)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            'snapshot directories must be owned by the caller and private')


def safe_parts(name):
    require(type(name) is str and 0 < len(name) <= 1024, 'invalid snapshot entry name')
    parts = name.split('/')
    require(len(parts) <= 12 and all(NAME.fullmatch(part) and part not in ('.', '..') for part in parts),
            'unsupported snapshot path')
    return parts


def transfer(fd, name, *, output=None, cap=MAX_FILE):
    with os.fdopen(os.open(name, READ, dir_fd=fd), 'rb') as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and not before.st_mode & 0o077
                and 0 <= before.st_size <= cap, 'snapshot file is not an owned bounded private regular file')
        checksum = hashlib.sha256()
        length = 0
        while block := source.read(min(128 << 10, cap - length + 1)):
            length += len(block)
            require(length <= cap, 'snapshot file exceeds its size bound')
            checksum.update(block)
            if output is not None:
                output.write(block)
        after = os.fstat(source.fileno())
        require(length == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns,
                'snapshot file changed while being copied')
    return {'bytes': length, 'sha256': checksum.hexdigest()}


def read_small(path, cap, directory=None):
    with os.fdopen(os.open(path, READ, dir_fd=directory), 'rb') as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
                and 0 < info.st_size <= cap, 'owned private snapshot metadata required')
        raw = source.read(cap + 1)
    require(len(raw) == info.st_size, 'snapshot metadata changed or exceeds its size bound')
    return raw


def encode(manifest):
    return (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('ascii')


def write_stream(fd, name, path, cap):
    with path.open('xb') as output:
        value = transfer(fd, name, output=output, cap=cap)
        output.flush()
        os.fsync(output.fileno())
    return value


def sync_dir(path):
    fd = os.open(path, DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Inventory:
    def __init__(self):
        self.directories = []
        self.files = {}
        self.bytes = 0
        self.cas_files = 0

    def record(self, path, reference):
        self.bytes += reference['bytes']
        require(self.bytes <= MAX_BYTES, 'snapshot exceeds its aggregate byte bound')
        parts = safe_parts(path)
        if len(parts) >= 4 and parts[:2] == ['installation', 'objects'] and parts[3] == 'sha256':
            require(len(parts) == 6 and TENANT.fullmatch(parts[2]) and SHA256.fullmatch(parts[5])
                    and parts[4] == parts[5][:2] and reference['sha256'] == parts[5],
                    'content-addressed bytes differ from their path')
            self.cas_files += 1
        self.files[path] = reference
        self.limit()

    def limit(self):
        require(len(self.files) + len(self.directories) <= MAX_ENTRIES, 'snapshot exceeds its entry bound')

    def tree(self, fd, prefix, destination):
        original = os.fstat(fd)
        if prefix:
            private_directory(fd)
            self.directories.append(prefix)
            self.limit()
            if destination is not None:
                destination.mkdir(mode=0o700)
        with os.scandir(fd) as entries:
            for entry in entries:
                name = entry.name
                if not prefix and name == SNAPSHOT:
                    continue
                relative = prefix + '/' + name if prefix else name
                safe_parts(relative)
                target = destination / name if destination is not None else None
                if entry.is_dir(follow_symlinks=False):
                    nested = os.open(name, DIR, dir_fd=fd)
                    try:
                        self.tree(nested, relative, target)
                    finally:
                        os.close(nested)
                else:
                    cap = min(MAX_FILE, MAX_BYTES - self.bytes)
                    ref = transfer(fd, name, cap=cap) if target is None else write_stream(fd, name, target, cap)
                    self.record(relative, ref)
        require(original.st_mtime_ns == os.fstat(fd).st_mtime_ns, 'snapshot directory changed during enumeration')
        if destination is not None:
            sync_dir(destination)

    def manifest(self):
        require(REQUIRED <= set(self.files), 'snapshot is missing required database, credential or checkpoint files')
        require(ROOTS <= set(self.directories) and all(
            path.split('/')[0] in ROOTS for path in self.directories), 'snapshot directory inventory differs')
        require(all(path in ('pagination.key', 'journal-checkpoint.json') or path.split('/')[0] in ROOTS
                    for path in self.files), 'snapshot file inventory differs')
        return {'schema': 1, 'profile': PROFILE, 'directories': sorted(self.directories), 'files': self.files,
                'bytes': self.bytes, 'verified_cas_files': self.cas_files}


def journal_heads(journal):
    require(type(journal) is list and len(journal) <= 4096, 'invalid journal checkpoint inventory')
    tenants = {}
    for entry in journal:
        require(type(entry) is dict and set(entry) == {'tenant', 'event_count', 'last_sequence', 'last_hash'}
                and type(entry['tenant']) is str and TENANT.fullmatch(entry['tenant'])
                and type(entry['event_count']) is int and type(entry['last_sequence']) is int
                and 0 < entry['event_count'] <= entry['last_sequence'] < 1 << 63
                and type(entry['last_hash']) is str and SHA256.fullmatch(entry['last_hash'])
                and entry['tenant'] not in tenants, 'invalid journal checkpoint identity')
        tenants[entry['tenant']] = entry
    return tenants


def check_supported_inputs(root):
    require(read_small(root / 'database/PG_VERSION', 8).strip() == b'16', 'a PostgreSQL 16 physical backup is required')
    key = read_small(root / 'pagination.key', 128)
    encoded = key.strip()
    require(re.fullmatch(rb'[A-Za-z0-9_-]{43}', encoded) is not None
            and len(base64.urlsafe_b64decode(encoded + b'=')) == 32, 'a valid cratectl pagination key file is required')
    observed = root / 'installation/pagination.key'
    if observed.exists():
        require(read_small(observed, 128).strip() == encoded, 'installation and separately retained pagination keys differ')
    journal_heads(json.loads(read_small(root / 'journal-checkpoint.json', 1 << 20), object_pairs_hook=unique_members))
    with tempfile.TemporaryDirectory(prefix='cratectl-cold-verify-') as work:
        code, output = run_owned_client(['pg_verifybackup', '--exit-on-error', root.absolute() / 'database'],
                                        work, os.environ, timeout=300, output_limit=128 << 10)
    require(code == 0 and 'backup successfully verified' in output, 'stock pg_verifybackup failed')


def publish_snapshot(staging, output, encoded):
    require(len(encoded) <= MAX_MANIFEST, 'snapshot manifest exceeds its size bound')
    with (staging / SNAPSHOT).open('xb') as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    sync_dir(staging)
    require(not output.exists() and not output.is_symlink(), 'snapshot output already exists')
    staging.rename(output)
    sync_dir(output.parent)


def capture(database, installation, pagination, journal, output):
    require(not any(output.parent.resolve().is_relative_to(source.resolve()) for source in (database, installation)),
            'snapshot output must be outside the source directories')
    with tempfile.TemporaryDirectory(prefix='cratectl-cold-snapshot-', dir=output.parent) as work:
        staging = Path(work) / 'snapshot'
        staging.mkdir(mode=0o700)
        inventory = Inventory()
        for prefix, source in [('database', database), ('installation', installation)]:
            fd = os.open(source, DIR)
            try:
                inventory.tree(fd, prefix, staging / prefix)
            finally:
                os.close(fd)
        for name, source, cap in [('pagination.key', pagination, 128), ('journal-checkpoint.json', journal, 1 << 20)]:
            inventory.record(name, write_stream(None, source, staging / name, cap))
        prepared = inventory.manifest()
        check_supported_inputs(staging)
        encoded = encode(prepared)
        publish_snapshot(staging, output, encoded)
        return hashlib.sha256(encoded).hexdigest()


def verify(root, expected, *, staged_files=None):
    require(type(expected) is str and SHA256.fullmatch(expected), 'independently trusted snapshot SHA-256 required')
    fd = os.open(root, DIR)
    try:
        private_directory(fd)
        raw = read_small(SNAPSHOT, MAX_MANIFEST, directory=fd)
        require(hashlib.sha256(raw).hexdigest() == expected, 'snapshot manifest SHA-256 differs')
        inventory = Inventory()
        inventory.tree(fd, '', staged_files)
        observed = inventory.manifest()
        require(encode(observed) == raw, 'captured snapshot file or directory inventory differs')
        check_supported_inputs(root if staged_files is None else staged_files)
        require(os.path.samestat(os.stat(root, follow_symlinks=False), os.fstat(fd)), 'snapshot directory changed during verification')
        return observed
    finally:
        os.close(fd)


def materialize(root, expected, output):
    require(not output.parent.resolve().is_relative_to(root.resolve()), 'restore output must be outside the sealed source')
    require(not output.exists() and not output.is_symlink(), 'snapshot output already exists')
    with tempfile.TemporaryDirectory(prefix='cratectl-cold-restore-', dir=output.parent) as work:
        staging = Path(work) / 'snapshot'
        staging.mkdir(mode=0o700)
        observed = verify(root, expected, staged_files=staging)
        publish_snapshot(staging, output, encode(observed))
    return output


def check_restored_database(root, expected):
    observed = verify(root, expected)
    journal = journal_heads(json.loads(read_small(root / 'journal-checkpoint.json', 1 << 20),
                                       object_pairs_hook=unique_members))
    with tempfile.TemporaryDirectory(prefix='cratectl-cold-database-check-') as work:
        code, stdout = run_owned_client(['psql', '-X', '-q', '-At', '-w', '-v', 'ON_ERROR_STOP=1'],
                                       work, os.environ, input_text=RESTORE_QUERY, timeout=45,
                                       output_limit=4 << 20, capture_limit=4 << 20)
    require(code == 0, 'the restored read-only database check failed')
    result = json.loads(stdout, object_pairs_hook=unique_members)
    version = result['schema'].get('version') if type(result['schema']) is dict else None
    approved = RESTORE_SCHEMAS.get(version) if type(version) is int else None
    require(approved is not None and result['schema'] == {'version': version, 'checksum': approved[0]}
            and result['runtime_restricted'] is True and result['runtime_stopped'] is True,
            'restored schema, maintenance authority or stopped runtime differs')
    coverage = result['coverage']
    require(coverage['tenant_tables'] == coverage['forced'] == approved[1] and coverage['runtime_owned'] == 0,
            'restored tenant tables lack forced RLS or have an unsafe owner')
    require(journal_heads(result['journal']) == journal, 'restored database journal heads differ from the sealed checkpoint')
    refs = result['references']
    require(type(refs) is list and len(refs) <= MAX_ENTRIES, 'restored reference inventory exceeds its bound')
    for ref in refs:
        tenant, digest, size = ref['tenant'], ref['digest'], ref['size']
        require(type(tenant) is str and TENANT.fullmatch(tenant)
                and type(digest) is str and SHA256.fullmatch(digest)
                and type(size) is int and 0 <= size <= MAX_FILE, 'invalid restored object reference')
        name = f'installation/objects/{tenant}/sha256/{digest[:2]}/{digest}'
        binding = observed['files'].get(name)
        require(binding is not None and size == binding['bytes'],
                'restored object reference has no verified bytes in the sealed snapshot')
    return {'schema': version, 'forced_tenant_tables': coverage['forced'],
            'journal_heads': len(journal), 'matched_object_references': len(refs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    pair = actions.add_parser('capture')
    for name in ('database', 'installation', 'pagination-key', 'journal-checkpoint', 'directory'):
        pair.add_argument('--' + name, type=Path, required=True)
    for action in ('verify', 'check-restore', 'materialize'):
        check = actions.add_parser(action)
        check.add_argument('directory', type=Path)
        check.add_argument('--sha256', required=True)
        if action == 'materialize':
            check.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == 'check-restore':
            print(json.dumps(check_restored_database(args.directory, args.sha256)))
        elif args.action == 'verify':
            observed = verify(args.directory, args.sha256)
            print(json.dumps({'files': len(observed['files']), 'bytes': observed['bytes'],
                              'verified_cas_files': observed['verified_cas_files']}))
        else:
            output = args.output if args.action == 'materialize' else args.directory
            fd = os.open(output.parent, DIR)
            try:
                private_directory(fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if args.action == 'materialize':
                    print(materialize(args.directory, args.sha256, output))
                else:
                    print(capture(args.database, args.installation, args.pagination_key,
                                  args.journal_checkpoint, output))
            finally:
                os.close(fd)
    except (OSError, ValueError, RuntimeError, RecursionError, TypeError, KeyError) as error:
        raise SystemExit(f'Cold snapshot failed: {error}') from None


if __name__ == '__main__':
    main()
