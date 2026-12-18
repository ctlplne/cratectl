#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Measure tenant-wide search in a large tenant (REPO.SEARCH).

On a private PostgreSQL and the candidate cratectld (ephemeral loopback
ports) this seeds one tenant with 1,000,000 artifacts across 100 hosted
repositories, ten of them restricted with a read grant on five, and times
GET /api/v1/search as a reader and as an administrator: a term matching one
artifact, a term matching none (so every readable artifact is examined),
common terms, a digest prefix, and ten consecutive pages of a broad term.
Every sample is kept; there is no target to adjust. Private data is removed.

Usage: python3 -I scripts/profile_search.py --bin DIR --report PATH
"""
import argparse
import json
import math
import os
import pathlib
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PG = ROOT / '.cache/cratectl-conda-zst-pg-bin'
TENANT = 'search-tenant'
NEEDLE = 'needle-7f3a9c'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def percentile(samples, fraction):
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', required=True)
    parser.add_argument('--report', required=True)
    parser.add_argument('--repositories', type=int, default=100)
    parser.add_argument('--artifacts-per-repository', type=int, default=10000)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--limit', type=int, default=100)
    args = parser.parse_args()
    if args.repositories < 20 or args.artifacts_per_repository < 1000 or args.artifacts_per_repository % 10 or args.samples < 3:
        raise SystemExit('need at least 20 repositories, 1,000 artifacts each (a multiple of 10) and 3 samples')
    bindir = pathlib.Path(args.bin).resolve()
    os.umask(0o077)
    private = pathlib.Path(tempfile.mkdtemp(prefix='cratectl-search-profile-', dir=ROOT / '.private'))
    pg_port, http_port = free_port(), free_port()
    base = f'http://127.0.0.1:{http_port}'
    owner_key, runtime_key = secrets.token_hex(24), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CRATECTL_', 'PG'))}
    env.update(CRATECTL_OWNER_DSN=f'postgres://cratectl_owner:{owner_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable',
               CRATECTL_DSN=f'postgres://cratectl_app:{runtime_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable', GOMAXPROCS='8')
    data, objects = private / 'db', private / 'objects'
    psql = [PG / 'psql', '-qXAtw', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-p', str(pg_port), '-U', 'cratectl_owner', '-d', 'postgres']
    pg_env = {**env, 'PGPASSWORD': owner_key}
    restricted = list(range(args.repositories - 10, args.repositories))
    granted = restricted[:5]
    report = {'candidate': subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
              'host': {'cpu': subprocess.run(['sysctl', '-n', 'machdep.cpu.brand_string'], capture_output=True, text=True).stdout.strip(),
                       'logical_cpus': os.cpu_count(), 'memory_bytes': int(subprocess.run(['sysctl', '-n', 'hw.memsize'], capture_output=True, text=True).stdout)},
              'configuration': {'GOMAXPROCS': 8, 'transport': 'loopback HTTP (dev profile)', 'database': 'PostgreSQL 16 on the same host, shared_buffers 1GB',
                                'page_limit': args.limit, 'samples_per_query': args.samples},
              'dataset_parameters': {'tenants': 1, 'repositories': args.repositories, 'artifacts_per_repository': args.artifacts_per_repository,
                                     'restricted_repositories': len(restricted), 'reader_grants': len(granted)},
              'results': {}}

    def sql(text):
        return subprocess.run(psql, env=pg_env, input=text, capture_output=True, text=True, check=True).stdout.strip()

    def run(label, argv):
        with (private / (label + '.log')).open('xb') as out:
            if subprocess.run(argv, env=env, stdout=out, stderr=subprocess.STDOUT, timeout=600).returncode:
                raise RuntimeError(label + ' failed; see ' + str(private / (label + '.log')))

    def api(method, path, token, body=None, headers=None):
        req = urllib.request.Request(base + path, data=body, method=method, headers={'Authorization': 'Bearer ' + token, **(headers or {})})
        with urllib.request.urlopen(req, timeout=600) as r:
            return r.status, r.read()

    server = None
    try:
        pw = private / 'pw'
        pw.write_text(owner_key + '\n')
        run('init', [PG / 'initdb', '-D', data, '--username=cratectl_owner', '--auth=scram-sha-256', '--locale=C', '--encoding=UTF8', '--pwfile=' + str(pw)])
        pw.unlink()
        run('start', [PG / 'pg_ctl', '-D', data, '-l', private / 'postgres.log', '-o',
                      f"-h 127.0.0.1 -p {pg_port} -c unix_socket_directories='' -c max_connections=64 -c shared_buffers=1GB", 'start', '-w'])
        sql(f"CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD '{runtime_key}';\n")
        run('migrate', [bindir / 'cratectld', 'migrate'])
        tokens = {}
        for actor, role in (('operator', 'admin'), ('search-reader', 'reader')):
            token_file = private / (actor + '.token')
            run('provision-' + actor, [bindir / 'cratectld', 'provision', '--tenant', TENANT, '--actor', actor, '--role', role, '--token-file', token_file, '--expires-in', '6h'])
            tokens[actor] = token_file.read_text().strip()
        admin, reader = tokens['operator'], tokens['search-reader']
        log = (private / 'cratectld.log').open('xb')
        server = subprocess.Popen([bindir / 'cratectld', 'serve', '--dev-loopback-http', '--listen', f'127.0.0.1:{http_port}', '--public-url', base, '--objects', objects,
                                   '--pagination-key-file', private / 'pagination.key'], env=env, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(200):
            try:
                urllib.request.urlopen(base + '/health/ready', timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        json_headers = lambda key: {'Content-Type': 'application/json', 'Idempotency-Key': key}
        names = [f'repo-{n:03d}' for n in range(args.repositories)]
        for n, name in enumerate(names):
            access = 'restricted' if n in restricted else 'tenant'
            api('POST', '/api/v1/repositories', admin, json.dumps({'name': name, 'format': 'generic', 'mode': 'hosted', 'access': access}).encode(), json_headers(f'search-repo-{n}'))
        for n in granted:
            api('PUT', f'/api/v1/repositories/{names[n]}/grants', admin, json.dumps({'actor': 'search-reader', 'read': True}).encode(), json_headers(f'search-grant-{n}'))
        # Real stored objects give the seeded records valid digests.
        digests = []
        for i, size in enumerate((1024, 4096, 65536)):
            body = os.urandom(size)
            api('PUT', f'/r/{names[0]}/seed/{i}.bin', admin, body)
            digests.append((sql(f"SELECT set_config('cratectl.tenant','{TENANT}',false); SELECT digest FROM cratectl.artifacts WHERE repository='{names[0]}' AND path='seed/{i}.bin'").splitlines()[-1], size))
        (a, sa), (b, sb), (c, sc) = digests
        started = time.time()
        per = args.artifacts_per_repository
        for name in names:
            sql(f"""BEGIN; SELECT set_config('cratectl.tenant','{TENANT}',true);
INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type)
SELECT '{TENANT}','{name}','org/example/lib-'||(g/10)||'/1.0.'||(g%10)||'/lib-'||(g/10)||'-1.0.'||(g%10)||'.jar',
 CASE WHEN g%50=0 THEN '{c}' WHEN g%5=0 THEN '{b}' ELSE '{a}' END,
 CASE WHEN g%50=0 THEN {sc} WHEN g%5=0 THEN {sb} ELSE {sa} END,'application/java-archive'
FROM generate_series(0,{per - 1}) g; COMMIT;""")
        # One artifact in one tenant-wide repository matches the rare term.
        needle_repository = names[len(names) // 2]
        sql(f"""BEGIN; SELECT set_config('cratectl.tenant','{TENANT}',true);
INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type) VALUES
 ('{TENANT}','{needle_repository}','org/example/{NEEDLE}/1.0.0/{NEEDLE}-1.0.0.jar','{a}',{sa},'application/java-archive'); COMMIT;""")
        sql('ANALYZE;')
        count = int(sql(f"SELECT set_config('cratectl.tenant','{TENANT}',false); SELECT count(*) FROM cratectl.artifacts").splitlines()[-1])
        readable = (args.repositories - len(restricted) + len(granted)) * per + 1
        report['results']['dataset'] = {'artifacts': count, 'readable_by_reader': readable, 'seed_seconds': round(time.time() - started, 1),
                                        'database_bytes': int(sql("SELECT pg_database_size('postgres')"))}

        def search(token, query, cursor=''):
            params = {'q': query, 'limit': str(args.limit)}
            if cursor:
                params['cursor'] = cursor
            t0 = time.perf_counter()
            status, raw = api('GET', '/api/v1/search?' + urllib.parse.urlencode(params), token)
            elapsed = (time.perf_counter() - t0) * 1000
            body = json.loads(raw)
            return elapsed, len(body['items']), body.get('next') or ''

        lib_matches = sum(1 for g in range(per // 10) if str(g).startswith('1')) * 10
        queries = {
            'one match': (NEEDLE, 1),
            'no match': ('absent-zz9q', 0),
            'common term (lib-1)': ('lib-1', None),
            'every artifact (.jar)': ('.jar', None),
            'digest prefix': (b[:12], None),
        }
        expected_lib = {'reader': lib_matches * (args.repositories - len(restricted) + len(granted)), 'admin': lib_matches * args.repositories}
        results = {}
        for who, token in (('reader', reader), ('admin', admin)):
            for label, (query, want) in queries.items():
                search(token, query)  # warm
                samples, first_page = [], None
                for _ in range(args.samples):
                    elapsed, items, cursor = search(token, query)
                    samples.append(elapsed)
                    first_page = (items, bool(cursor))
                if want is not None and first_page[0] != want:
                    raise RuntimeError(f'{who} {label}: {first_page[0]} results, expected {want}')
                if want is None and (first_page[0] != args.limit or not first_page[1]):
                    raise RuntimeError(f'{who} {label}: first page of {first_page[0]} without a next page')
                results[f'{who}: {label}'] = {'query': query, 'first_page_items': first_page[0], 'more_pages': first_page[1],
                                              'p50_ms': round(percentile(samples, 0.5), 1), 'p95_ms': round(percentile(samples, 0.95), 1),
                                              'max_ms': round(max(samples), 1), 'samples_ms': [round(s, 1) for s in samples]}
            # Ten consecutive pages of the broad term.
            cursor, pages = '', []
            for _ in range(10):
                elapsed, items, cursor = search(token, '.jar', cursor)
                pages.append(round(elapsed, 1))
                if items != args.limit or not cursor:
                    raise RuntimeError(f'{who}: a page of {items} items ended the broad search early')
            results[f'{who}: ten pages of .jar'] = {'page_ms': pages, 'p50_ms': round(percentile(pages, 0.5), 1), 'max_ms': max(pages)}
            if who != 'reader':
                continue
            # Counting every match of the common term, page by page.
            cursor, total, started = '', 0, time.perf_counter()
            while True:
                _, items, cursor = search(token, 'lib-1', cursor)
                total += items
                if not cursor:
                    break
            if total != expected_lib[who]:
                raise RuntimeError(f'{who}: lib-1 matched {total}, expected {expected_lib[who]}')
            results[f'{who}: every page of lib-1'] = {'matches': total, 'pages': math.ceil(total / args.limit), 'seconds': round(time.perf_counter() - started, 1)}
        report['results']['search'] = results
        report['passed'] = True
    finally:
        if server and server.poll() is None:
            server.terminate()
            try:
                server.wait(30)
            except subprocess.TimeoutExpired:
                server.kill()
        if (data / 'postmaster.pid').exists():
            subprocess.run([PG / 'pg_ctl', '-D', data, 'stop', '-w', '-m', 'fast'], capture_output=True)
        pathlib.Path(args.report).write_text(json.dumps(report, indent=1) + '\n')
        shutil.rmtree(private, ignore_errors=True)
    print(json.dumps({'passed': report.get('passed'), 'report': args.report}))
    return 0 if report.get('passed') else 1


if __name__ == '__main__':
    sys.exit(main())
