#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Measure the standard profile (QUAL.STANDARD-PROFILE, QUAL.PERFORMANCE-COST).

On a private PostgreSQL and the candidate cratectld (GOMAXPROCS=8, ephemeral
loopback ports) this seeds 1,000,000 artifact-version records across 100
tenants with mixed sizes, then measures against GOAL section 17:

- warm authorized metadata resolution (HEAD of random versions across all
  tenants, each with its own credential) at 1,000 requests/second with
  stock vegeta: p95 < 100 ms and p99 < 250 ms on loopback;
- large-object transfer of a 1 GiB and a 10 GiB object through cratectl
  against two direct HTTP paths to the same stored file, read in turn with
  the same curl: stock Python http.server, which copies through user space,
  and a standard-library Python server that sends with sendfile. Each size
  must reach at least 80 percent of the faster of the two;
- peak daemon memory while streaming a 1 GiB and a 10 GiB object: the larger
  object must not grow memory proportionally;
- empty-install size, idle memory and CPU, and database growth;
- with --scrapes, the time of a /metrics scrape after a job and an integrity
  check are added for every version, alone and while the metadata reads run.

Every sample is kept; targets are not adjusted. Private data is removed.

Usage: python3 -I scripts/profile_standard.py --bin DIR --vegeta PATH --report PATH
"""
import argparse
import hashlib
import json
import os
import pathlib
import random
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PG = ROOT / '.cache/cratectl-conda-zst-pg-bin'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def rss(pid):
    out = subprocess.run(['ps', '-o', 'rss=,%cpu=', '-p', str(pid)], capture_output=True, text=True).stdout.split()
    return (int(out[0]) * 1024, float(out[1])) if out else (0, 0.0)


class Peak:
    def __init__(self, pid):
        self.pid, self.peak, self.stop = pid, 0, threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        while not self.stop.is_set():
            self.peak = max(self.peak, rss(self.pid)[0])
            time.sleep(0.1)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join()


# A direct path that sends the stored file with sendfile, as cratectld does
# (net/http's ServeContent), built only from Python's standard library. Run
# as: python3 -I -c DIRECT_SENDFILE PORT DIRECTORY.
DIRECT_SENDFILE = r"""
import http.server, os, sys
root = sys.argv[2]
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        name = self.path.lstrip('/')
        if not name or '/' in name or name.startswith('.'):
            self.send_error(404)
            return
        try:
            f = open(os.path.join(root, name), 'rb')
        except OSError:
            self.send_error(404)
            return
        with f:
            self.send_response(200)
            self.send_header('Content-Length', str(os.fstat(f.fileno()).st_size))
            self.end_headers()
            self.connection.sendfile(f)
    def log_message(self, *args):
        pass
http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()
"""


def wait_http(port):
    """Wait until something answers HTTP on the loopback port."""
    for _ in range(100):
        try:
            urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=1)
            return
        except urllib.error.HTTPError:
            return
        except OSError:
            time.sleep(0.1)
    raise SystemExit(f'nothing answered on port {port}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', required=True)
    parser.add_argument('--vegeta', required=True)
    parser.add_argument('--report', required=True)
    parser.add_argument('--rate', type=int, default=1000)
    parser.add_argument('--seconds', type=int, default=120)
    parser.add_argument('--transfer-concurrency', type=int, default=512)
    parser.add_argument('--skip-large', action='store_true')
    parser.add_argument('--scrapes', type=int, default=0, help='time this many /metrics scrapes, one a second, before the metadata reads and again during them')
    parser.add_argument('--tenants', type=int, default=100, help='standard profile: 100; large profile: 1000')
    parser.add_argument('--versions-per-tenant', type=int, default=10000, help='standard: 10000 (1M total); large: 10000 with 1000 tenants (10M)')
    parser.add_argument('--slow-query-log', help='copy statements slower than 50 ms to this file')
    parser.add_argument('--traces', help='export sampled request spans (OTLP JSON, one request per line) to this absolute path, for a breakdown of request time')
    parser.add_argument('--trace-ratio', type=float, default=0.02, help='share of requests traced with --traces')
    parser.add_argument('--pool-max-conns', type=int, help="the server's PostgreSQL pool size (pgxpool's pool_max_conns); default: pgxpool's, max(4, CPU count)")
    parser.add_argument('--diagnostics', help="keep, in this new directory under .private, the PostgreSQL log (statements over 50 ms, autovacuum, checkpoints, lock waits), the server's log with Go GC traces, its OTLP metrics each second, and vegeta's per-request results as CSV")
    args = parser.parse_args()
    TENANTS, VERSIONS = args.tenants, args.versions_per_tenant
    diagnostics = None
    if args.diagnostics:
        diagnostics = pathlib.Path(args.diagnostics).resolve()
        if not diagnostics.is_relative_to(ROOT / '.private'):
            raise SystemExit('--diagnostics must name a new directory under .private')
        diagnostics.mkdir(mode=0o700)
    bindir, vegeta = pathlib.Path(args.bin).resolve(), pathlib.Path(args.vegeta).resolve()
    os.umask(0o077)
    private = pathlib.Path(tempfile.mkdtemp(prefix='cratectl-profile-', dir=ROOT / '.private'))
    pg_port, http_port = free_port(), free_port()
    base = f'http://127.0.0.1:{http_port}'
    owner_key, runtime_key = secrets.token_hex(24), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CRATECTL_', 'PG'))}
    env.update(CRATECTL_OWNER_DSN=f'postgres://cratectl_owner:{owner_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable',
               CRATECTL_DSN=f'postgres://cratectl_app:{runtime_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable')
    data, objects = private / 'db', private / 'objects'
    psql = [PG / 'psql', '-qXAtw', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-p', str(pg_port), '-U', 'cratectl_owner', '-d', 'postgres']
    pg_env = {**env, 'PGPASSWORD': owner_key}
    report = {'candidate': subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
              'host': {'cpu': subprocess.run(['sysctl', '-n', 'machdep.cpu.brand_string'], capture_output=True, text=True).stdout.strip(),
                       'logical_cpus': os.cpu_count(), 'memory_bytes': int(subprocess.run(['sysctl', '-n', 'hw.memsize'], capture_output=True, text=True).stdout)},
              'configuration': {'GOMAXPROCS': 8, 'transfer_concurrency': args.transfer_concurrency, 'transport': 'loopback HTTP (dev profile)', 'storage': 'local APFS SSD object directory', 'database': 'PostgreSQL 16 on the same host',
                                'trace_ratio': args.trace_ratio if args.traces else 0, 'pool_max_conns': args.pool_max_conns or 'pgxpool default'},
              'dataset_parameters': {'tenants': args.tenants, 'versions_per_tenant': args.versions_per_tenant},
              'targets': {'metadata_rate': args.rate, 'p95_ms': 100, 'p99_ms': 250, 'large_object_ratio': 0.8, 'memory_growth_ratio_max': 2.0}, 'results': {}, 'verdict': []}

    def sql(text):
        return subprocess.run(psql, env=pg_env, input=text, capture_output=True, text=True, check=True).stdout.strip()

    def run(label, argv, environment=env):
        with (private / (label + '.log')).open('xb') as out:
            if subprocess.run(argv, env=environment, stdout=out, stderr=subprocess.STDOUT, timeout=600).returncode:
                raise RuntimeError(label + ' failed; see ' + str(private / (label + '.log')))

    def api(method, path, token, body=None, headers=None):
        req = urllib.request.Request(base + path, data=body, method=method, headers={'Authorization': 'Bearer ' + token, **(headers or {})})
        with urllib.request.urlopen(req, timeout=600) as r:
            return r.status, r.read()

    server = scraped = None
    try:
        pw = private / 'pw'
        pw.write_text(owner_key + '\n')
        run('init', [PG / 'initdb', '-D', data, '--username=cratectl_owner', '--auth=scram-sha-256', '--locale=C', '--encoding=UTF8', '--pwfile=' + str(pw)])
        pw.unlink()
        run('start', [PG / 'pg_ctl', '-D', data, '-l', private / 'postgres.log', '-o', f"-h 127.0.0.1 -p {pg_port} -c unix_socket_directories='' -c max_connections=64 -c shared_buffers=1GB" + (" -c log_min_duration_statement=" + os.environ.get('CRATECTL_PROFILE_LOG_MS', '50') if args.slow_query_log or diagnostics else "")
                      + (" -c log_autovacuum_min_duration=0 -c log_lock_waits=on -c log_checkpoints=on" if diagnostics else ""), 'start', '-w'])
        sql(f"CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD '{runtime_key}';\n")
        run('migrate', [bindir / 'cratectld', 'migrate'])
        report['results']['empty_install'] = {'database_bytes': int(sql("SELECT pg_database_size('postgres')")), 'binaries_bytes': sum((bindir / b).stat().st_size for b in ('cratectld', 'cratectl'))}
        tokens = []
        for n in range(TENANTS):
            tf = private / f't{n}.token'
            run(f'provision-{n}', [bindir / 'cratectld', 'provision', '--tenant', f'tenant-{n:03d}', '--actor', 'operator', '--role', 'admin', '--token-file', tf, '--expires-in', '6h'])
            tokens.append(tf.read_text().strip())
        log = (private / 'cratectld.log').open('xb')
        server = subprocess.Popen([bindir / 'cratectld', 'serve', '--dev-loopback-http', '--listen', f'127.0.0.1:{http_port}', '--public-url', base, '--objects', objects,
                                   '--pagination-key-file', private / 'pagination.key', '--max-object-bytes', str(11 << 30), '--transfer-timeout', '30m',
                                   '--transfer-concurrency', str(args.transfer_concurrency)] +
                                  (['--otlp-traces-file', str(pathlib.Path(args.traces).resolve()), '--otlp-trace-ratio', str(args.trace_ratio), '--otlp-interval', '1s'] if args.traces else []) +
                                  (['--otlp-metrics-file', str(private / 'otlp-metrics.jsonl'), '--otlp-interval', '1s'] if diagnostics else []),
                                  env={**{k: v for k, v in env.items() if k != 'CRATECTL_OWNER_DSN'}, 'GOMAXPROCS': '8', **({'GODEBUG': 'gctrace=1'} if diagnostics else {}),
                                       **({'CRATECTL_DSN': env['CRATECTL_DSN'] + f'&pool_max_conns={args.pool_max_conns}'} if args.pool_max_conns else {})},
                                  stdout=log, stderr=subprocess.STDOUT, cwd=private)
        for _ in range(200):
            try:
                urllib.request.urlopen(base + '/health/ready', timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        time.sleep(5)
        idle = [rss(server.pid) for _ in range(10) if not time.sleep(1)]
        report['results']['idle'] = {'rss_bytes': max(r for r, _ in idle), 'cpu_percent': round(sum(c for _, c in idle) / len(idle), 2)}
        # Seed: three objects per tenant, then 10,000 version records each.
        sizes = (1024, 64 << 10, 1 << 20)
        seeds = []
        for n, token in enumerate(tokens):
            api('POST', '/api/v1/repositories', token, json.dumps({'name': 'pkgs', 'format': 'generic', 'mode': 'hosted', 'access': 'tenant'}).encode(),
                {'Content-Type': 'application/json', 'Idempotency-Key': f'profile-repo-{n}'})
            digests = []
            for i, size in enumerate(sizes):
                body = os.urandom(size)
                api('PUT', f'/r/pkgs/seed/{i}.bin', token, body)
                digests.append((hashlib.sha256(body).hexdigest(), size))
            seeds.append(digests)
        started = time.time()
        for n, digests in enumerate(seeds):
            (a, sa), (b, sb), (c, sc) = digests
            sql(f"""BEGIN; SELECT set_config('cratectl.tenant','tenant-{n:03d}',true);
INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type)
SELECT 'tenant-{n:03d}','pkgs','pkg-'||(g/10)||'/1.'||(g%10)||'/artifact.bin',
 CASE WHEN g%50=0 THEN '{c}' WHEN g%5=0 THEN '{b}' ELSE '{a}' END,
 CASE WHEN g%50=0 THEN {sc} WHEN g%5=0 THEN {sb} ELSE {sa} END,'application/octet-stream'
FROM generate_series(0,{VERSIONS - 1}) g; COMMIT;""")
        sql('ANALYZE cratectl.artifacts;')
        count = int(sql("SELECT count(*) FROM cratectl.artifacts"))
        report['results']['dataset'] = {'artifact_versions': count, 'tenants': TENANTS, 'seed_seconds': round(time.time() - started, 1),
                                        'size_mix': '80% 1 KiB, 18% 64 KiB, 2% 1 MiB', 'database_bytes': int(sql("SELECT pg_database_size('postgres')"))}
        # A second server on the same database exposes /metrics, which needs TLS.
        def scrapes():
            command = ['curl', '--silent', '--fail', '--noproxy', '*', '--cacert', private / 'metrics.crt', '--header', '@' + str(private / 'metrics.header'),
                       '--output', private / 'metrics.txt', '--write-out', '%{time_total}', f'https://127.0.0.1:{tls_port}/metrics']
            taken = []
            for _ in range(args.scrapes):
                taken.append(round(float(subprocess.run(command, capture_output=True, text=True, check=True).stdout) * 1000, 1))
                text = (private / 'metrics.txt').read_text()
                if 'health_readable 0' in text or 'recovery_health_readable 1' not in text or 'operations_health_readable 1' not in text:
                    raise RuntimeError('a scrape could not read the database')
                time.sleep(1)
            return {'milliseconds': taken, 'first_ms': taken[0], 'median_ms': sorted(taken)[len(taken) // 2], 'max_ms': max(taken), 'bytes': (private / 'metrics.txt').stat().st_size}
        if args.scrapes:
            damaged = VERSIONS // 1000
            for n, digests in enumerate(seeds):
                # Only the scrape reads these rows, so they skip the triggers
                # and foreign keys that the workers' own rows pass.
                sql(f"""BEGIN; SET LOCAL session_replication_role=replica; SELECT set_config('cratectl.tenant','tenant-{n:03d}',true);
INSERT INTO cratectl.jobs(tenant,sequence,task,queue,kind,payload,state)
SELECT 'tenant-{n:03d}',1000000+g,'event',CASE WHEN g%2=0 THEN 'events' ELSE 'integrity' END,'profile','{{}}',CASE WHEN g%1000=0 THEN 'failed' ELSE 'succeeded' END FROM generate_series(0,{VERSIONS - 1}) g;
INSERT INTO cratectl.integrity_observations(tenant,sequence,task,generation,repository,digest,size,status,worker)
SELECT 'tenant-{n:03d}',1000000+g,'event',1,'pkgs',CASE WHEN g<{damaged} THEN '{digests[0][0]}' ELSE encode(sha256(('{n}-'||g)::bytea),'hex') END,1024,
 CASE WHEN g<{damaged} THEN 'corrupt' ELSE 'verified' END,'profile' FROM generate_series(0,{VERSIONS - 1}) g; COMMIT;""")
            sql('ANALYZE cratectl.jobs; ANALYZE cratectl.integrity_observations;')
            tls_port = free_port()
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                            '-keyout', private / 'metrics.key', '-out', private / 'metrics.crt'], capture_output=True, check=True)
            secret = secrets.token_urlsafe(32)
            (private / 'metrics.token').write_text(secret)
            (private / 'metrics.header').write_text('Authorization: Bearer ' + secret)
            scraped = subprocess.Popen([bindir / 'cratectld', 'serve', '--listen', f'127.0.0.1:{tls_port}', '--public-url', f'https://127.0.0.1:{tls_port}', '--objects', objects,
                                        '--pagination-key-file', private / 'pagination.key', '--tls-cert', private / 'metrics.crt', '--tls-key', private / 'metrics.key', '--metrics-token-file', private / 'metrics.token'],
                                       env={**{k: v for k, v in env.items() if k != 'CRATECTL_OWNER_DSN'}, 'GOMAXPROCS': '8'}, stdout=log, stderr=subprocess.STDOUT, cwd=private)
            for _ in range(200):
                if subprocess.run(['curl', '--silent', '--fail', '--noproxy', '*', '--cacert', private / 'metrics.crt', '--output', '/dev/null', f'https://127.0.0.1:{tls_port}/health/ready']).returncode == 0:
                    break
                time.sleep(0.1)
            report['results']['scrape'] = {'jobs': int(sql('SELECT count(*) FROM cratectl.jobs')), 'integrity_checks': int(sql('SELECT count(*) FROM cratectl.integrity_observations')),
                                           'load_average_before': [round(x, 1) for x in os.getloadavg()], 'alone': scrapes()}
        # Metadata resolution with vegeta.
        rnd = random.Random(5)
        targets = private / 'targets.txt'
        with targets.open('w') as f:
            for _ in range(60000):
                n, g = rnd.randrange(TENANTS), rnd.randrange(VERSIONS)
                f.write(f'HEAD {base}/r/pkgs/pkg-{g // 10}/1.{g % 10}/artifact.bin\nAuthorization: Bearer {tokens[n]}\n\n')

        def attack(seconds, results=None):
            out = subprocess.run([vegeta, 'attack', '-targets', targets, '-rate', f'{args.rate}/s', '-duration', f'{seconds}s', '-workers', '64', '-max-workers', '512', '-keepalive=true'],
                                 capture_output=True, check=True).stdout
            if results:
                results.write_bytes(subprocess.run([vegeta, 'encode', '--to', 'csv'], input=out, capture_output=True, check=True).stdout)
            return json.loads(subprocess.run([vegeta, 'report', '-type', 'json'], input=out, capture_output=True, check=True).stdout)
        attack(30)
        during = {}
        side = threading.Thread(target=lambda: during.update(scrapes()), daemon=True) if args.scrapes else None
        if side:
            side.start()
        with Peak(server.pid) as peak:
            result = attack(args.seconds, diagnostics / 'vegeta-results.csv' if diagnostics else None)
        if side:
            side.join()
            if not during:
                raise RuntimeError('the scrapes during the reads failed')
            report['results']['scrape']['during_reads'] = during
        lat = result['latencies']
        report['results']['metadata_resolution'] = {'rate_per_second': round(result['rate'], 1), 'throughput': round(result['throughput'], 1), 'requests': result['requests'],
                                                    'success': result['success'], 'status_codes': result['status_codes'], 'p50_ms': lat['50th'] / 1e6, 'p95_ms': lat['95th'] / 1e6,
                                                    'p99_ms': lat['99th'] / 1e6, 'max_ms': lat['max'] / 1e6, 'peak_rss_bytes': peak.peak}
        m = report['results']['metadata_resolution']
        if m['success'] < 1 or m['p95_ms'] >= 100 or m['p99_ms'] >= 250 or m['throughput'] < 0.98 * args.rate:
            report['verdict'].append(f"metadata resolution missed its target: {m['throughput']}/s, p95 {m['p95_ms']} ms, p99 {m['p99_ms']} ms, success {m['success']}")
        # Large objects: throughput and memory.
        def large(gib):
            path = private / f'large-{gib}.bin'
            subprocess.run(['dd', 'if=/dev/urandom', 'of=' + str(path), 'bs=1048576', f'count={gib * 1024}'], capture_output=True, check=True)
            h = hashlib.sha256()
            with path.open('rb') as f:
                for chunk in iter(lambda: f.read(8 << 20), b''):
                    h.update(chunk)
            digest = h.hexdigest()
            t0 = time.time()
            subprocess.run(['curl', '--silent', '--fail', '--noproxy', '*', '--header', 'Authorization: Bearer ' + tokens[0], '--upload-file', path, f'{base}/r/pkgs/large/{gib}.bin'], check=True)
            publish = time.time() - t0
            path.unlink()
            stored = objects / 'tenant-000' / 'sha256' / digest[:2] / digest
            through, direct, sendfile = [], [], []
            # The first read fully verifies the stored object; later reads of
            # the unchanged file are the cache-hit path GOAL section 17
            # measures (ADR 0154). Both are reported; the ratios use the
            # warm reads. Wait out the read cache's racy window first.
            time.sleep(2.5)
            # The equivalent direct paths serve the same stored file over
            # loopback HTTP to the same curl: stock Python http.server, and
            # a standard-library server that sends with sendfile. Reads take
            # turns, so a change in background load touches every path.
            stock_port, sendfile_port = free_port(), free_port()
            servers = [subprocess.Popen([sys.executable, '-I', '-m', 'http.server', str(stock_port), '--bind', '127.0.0.1', '--directory', str(stored.parent)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
                       subprocess.Popen([sys.executable, '-I', '-c', DIRECT_SENDFILE, str(sendfile_port), str(stored.parent)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]

            def read(url, headers=()):
                t0 = time.time()
                subprocess.run(['curl', '--silent', '--fail', '--noproxy', '*', *headers, '--output', '/dev/null', url], check=True)
                return (gib << 30) / (time.time() - t0)
            try:
                wait_http(stock_port)
                wait_http(sendfile_port)
                authorized = ('--header', 'Authorization: Bearer ' + tokens[0])
                with Peak(server.pid) as peak:
                    cold = read(f'{base}/r/pkgs/large/{gib}.bin', authorized)
                    for _ in range(3):
                        through.append(read(f'{base}/r/pkgs/large/{gib}.bin', authorized))
                        direct.append(read(f'http://127.0.0.1:{stock_port}/{digest}'))
                        sendfile.append(read(f'http://127.0.0.1:{sendfile_port}/{digest}'))
            finally:
                for files in servers:
                    files.terminate()
                    files.wait()
            raw = []
            for _ in range(3):
                t0 = time.time()
                with stored.open('rb') as f:
                    while f.read(8 << 20):
                        pass
                raw.append((gib << 30) / (time.time() - t0))
            return {'gib': gib, 'publish_seconds': round(publish, 1), 'through_cratectl_cold_mib_s': round(cold / (1 << 20)), 'through_cratectl_mib_s': [round(x / (1 << 20)) for x in through],
                    'direct_http_mib_s': [round(x / (1 << 20)) for x in direct], 'direct_sendfile_mib_s': [round(x / (1 << 20)) for x in sendfile],
                    'raw_file_read_mib_s': [round(x / (1 << 20)) for x in raw], 'ratio_median': round(sorted(through)[1] / sorted(direct)[1], 3),
                    'sendfile_ratio_median': round(sorted(through)[1] / sorted(sendfile)[1], 3), 'peak_rss_bytes': peak.peak}
        if args.skip_large:
            report['passed'] = False
            report['verdict'].append('large-object phase skipped')
            return 1
        one = large(1)
        ten = large(10)
        report['results']['large_object'] = {'one_gib': one, 'ten_gib': ten, 'memory_growth_ratio': round(ten['peak_rss_bytes'] / max(one['peak_rss_bytes'], 1), 2)}
        for size in (one, ten):
            ratio = min(size['ratio_median'], size['sendfile_ratio_median'])
            if ratio < 0.8:
                report['verdict'].append(f"large-object transfer of {size['gib']} GiB reached {ratio:.0%} of the faster direct HTTP path, below 80%")
        if report['results']['large_object']['memory_growth_ratio'] > 2.0:
            report['verdict'].append('memory grew with object size')
        report['results']['database_growth_bytes'] = int(sql("SELECT pg_database_size('postgres')")) - report['results']['empty_install']['database_bytes']
        report['passed'] = not report['verdict']
    finally:
        for process in (scraped, server):
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(30)
                except subprocess.TimeoutExpired:
                    process.kill()
        if (data / 'postmaster.pid').exists():
            subprocess.run([PG / 'pg_ctl', '-D', data, 'stop', '-w', '-m', 'fast'], capture_output=True)
        pathlib.Path(args.report).write_text(json.dumps(report, indent=1) + '\n')
        if args.slow_query_log and (private / 'postgres.log').exists():
            shutil.copyfile(private / 'postgres.log', args.slow_query_log)
        if diagnostics:
            for name in ('postgres.log', 'cratectld.log', 'otlp-metrics.jsonl'):
                if (private / name).exists():
                    shutil.copyfile(private / name, diagnostics / name)
        shutil.rmtree(private, ignore_errors=True)
    print(json.dumps({'passed': report.get('passed'), 'verdict': report['verdict']}))
    return 0 if report.get('passed') else 1


if __name__ == '__main__':
    sys.exit(main())
