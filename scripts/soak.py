#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Soak a candidate cratectld under steady mixed load (QUAL.SOAK24H).

Starts a private PostgreSQL and the candidate cratectld on ephemeral
loopback ports (so ordinary integration runs on 35432/38443 stay free),
then drives a bounded mix for --duration: publishing small unique objects,
reading back and verifying random earlier ones, and paging the listing.
Every minute it samples the daemon's resident memory and open files and
checkpoints a JSON report, with the Go runtime's memory gauges from the
daemon's OTLP metrics file. It fails on any operation error, a resident
memory high-water in the final window above 1.5x the first window's (after
a 10-minute warm-up; each window is an hour, or a quarter of a run shorter
than four hours), the same for the live heap, goroutines growing by more
than 256, or open files growing by more than 64. Private data,
the database and objects are removed afterwards; the report remains.

The soak runs for 2 hours: on 2026-12-19 the owner converted it from 24
hours (GOAL.md section 17), for want of compute.

Usage: python3 -I scripts/soak.py --bin DIR --duration 2h --report PATH
"""
import argparse
import hashlib
import http.client
import json
import os
import pathlib
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
PG = ROOT / '.cache/cratectl-conda-zst-pg-bin'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def duration(text):
    m = re.fullmatch(r'(\d+)([smh])', text)
    if not m:
        raise argparse.ArgumentTypeError('use a duration like 90s, 30m or 24h')
    return int(m.group(1)) * {'s': 1, 'm': 60, 'h': 3600}[m.group(2)]


class Load:
    def __init__(self, port, token, seed):
        self.port, self.token = port, token
        self.lock = threading.Lock()
        self.published = []
        self.counts = {'publish': 0, 'read': 0, 'list': 0}
        self.errors = []
        self.latency = []
        self.random = random.Random(seed)
        self.sequence = 0

    def request(self, method, path, body=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        headers = {'Authorization': 'Bearer ' + self.token}
        if body is not None:
            headers['Content-Length'] = str(len(body))
            if path.startswith('/api/'):
                headers['Content-Type'] = 'application/json'
                headers['Idempotency-Key'] = 'soak-' + secrets.token_hex(8)
        started = time.monotonic()
        try:
            c.request(method, path, body=body, headers=headers)
            r = c.getresponse()
            data = r.read(8 << 20)
            return r.status, data, time.monotonic() - started
        finally:
            c.close()

    def error(self, what):
        with self.lock:
            if len(self.errors) < 200:
                self.errors.append({'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'error': what})

    def publish(self):
        with self.lock:
            self.sequence += 1
            n = self.sequence
        body = os.urandom(4096)
        path = f'/r/soak/objects/{n // 1000}/{n}.bin'
        try:
            status, _, took = self.request('PUT', path, body)
        except Exception as e:  # noqa: BLE001 - any failure is a soak error
            self.error(f'publish {path}: {e}')
            return
        if status != 201:
            self.error(f'publish {path}: HTTP {status}')
            return
        with self.lock:
            self.published.append((path, hashlib.sha256(body).hexdigest()))
            self.counts['publish'] += 1
            self.latency.append(took)

    def read(self):
        with self.lock:
            if not self.published:
                return
            path, digest = self.random.choice(self.published)
        try:
            status, data, took = self.request('GET', path)
        except Exception as e:  # noqa: BLE001
            self.error(f'read {path}: {e}')
            return
        if status != 200 or hashlib.sha256(data).hexdigest() != digest:
            self.error(f'read {path}: HTTP {status}, digest {"ok" if status == 200 else "-"}')
            return
        with self.lock:
            self.counts['read'] += 1
            self.latency.append(took)

    def page(self):
        with self.lock:
            if not self.published:
                return
        try:
            status, data, took = self.request('GET', '/api/v1/repositories/soak/artifacts?limit=50')
        except Exception as e:  # noqa: BLE001
            self.error(f'list: {e}')
            return
        if status != 200 or not json.loads(data).get('items'):
            self.error(f'list: HTTP {status}')
            return
        with self.lock:
            self.counts['list'] += 1
            self.latency.append(took)


def sample(pid):
    rss = int(subprocess.run(['ps', '-o', 'rss=', '-p', str(pid)], capture_output=True, text=True).stdout.strip() or 0) * 1024
    fds = subprocess.run(['lsof', '-n', '-P', '-p', str(pid)], capture_output=True, text=True).stdout.count('\n') - 1
    return rss, max(fds, 0)


def footprint(pid):
    """Return the process's physical footprint in bytes, or None.

    Resident size also counts clean file pages and, on macOS, memory the
    Go runtime has released (MADV_FREE_REUSABLE) that the kernel has not
    reclaimed. macOS's footprint and Linux's anonymous resident memory
    exclude both."""
    if sys.platform == 'darwin':
        out = subprocess.run(['footprint', '-p', str(pid)], capture_output=True, text=True).stdout
        m = re.search(r'Footprint: ([0-9.]+) ([KMG]?B)', out)
        if not m:
            return None
        return int(float(m.group(1)) * {'B': 1, 'KB': 1 << 10, 'MB': 1 << 20, 'GB': 1 << 30}[m.group(2)])
    try:
        with open(f'/proc/{pid}/status') as f:
            for line in f:
                if line.startswith('RssAnon:'):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return None


# The runtime gauges cratectld exports through OTLP, by sample key.
RUNTIME_GAUGES = {'cratectl.go.heap.objects': 'go_heap_objects_bytes', 'cratectl.go.heap.free': 'go_heap_free_bytes',
                  'cratectl.go.heap.released': 'go_heap_released_bytes', 'cratectl.go.memory': 'go_memory_bytes', 'cratectl.go.goroutines': 'goroutines'}


def latest_runtime_gauges(path):
    """Return the runtime gauges of the newest OTLP export in path, or none."""
    try:
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - (256 << 10)))
            lines = f.read().splitlines()
        request = json.loads(lines[-1])
    except (OSError, ValueError, IndexError):
        return {}
    gauges = {}
    for resource in request.get('resourceMetrics', []):
        for scope in resource.get('scopeMetrics', []):
            for metric in scope.get('metrics', []):
                key = RUNTIME_GAUGES.get(metric.get('name'))
                points = (metric.get('gauge') or {}).get('dataPoints') or []
                if key and points and str(points[-1].get('asInt', '')).isdigit():
                    gauges[key] = int(points[-1]['asInt'])
    return gauges


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', required=True)
    parser.add_argument('--duration', type=duration, default=duration('2h'))
    parser.add_argument('--report', required=True)
    parser.add_argument('--publish-per-second', type=float, default=2.0)
    parser.add_argument('--reads-per-second', type=float, default=8.0)
    args = parser.parse_args()
    bindir = pathlib.Path(args.bin).resolve()
    os.umask(0o077)
    private = pathlib.Path(tempfile.mkdtemp(prefix='cratectl-soak-', dir=ROOT / '.private'))
    pg_port, http_port = free_port(), free_port()
    owner_key, runtime_key, admin = secrets.token_hex(24), secrets.token_hex(24), None
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CRATECTL_', 'PG'))}
    env.update(CRATECTL_OWNER_DSN=f'postgres://cratectl_owner:{owner_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable',
               CRATECTL_DSN=f'postgres://cratectl_app:{runtime_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable')
    data = private / 'db'
    candidate = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    report = {'candidate': candidate, 'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'planned_seconds': args.duration,
              'topology': 'one candidate cratectld serve (dev loopback HTTP) and cratectld worker, as the install guide runs them, '
                          'and a private PostgreSQL 16, ephemeral loopback ports, one macOS ARM64 host',
              'load': {'publish_per_second': args.publish_per_second, 'reads_per_second': args.reads_per_second, 'object_bytes': 4096, 'list_every_seconds': 5},
              'samples': [], 'complete': False}
    report_path = pathlib.Path(args.report)

    def checkpoint():
        tmp = report_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(report, indent=1) + '\n')
        tmp.replace(report_path)

    def run(label, argv, environment=env, body=None):
        with (private / (label + '.log')).open('xb') as out:
            if subprocess.run(argv, env=environment, input=body, stdout=out, stderr=subprocess.STDOUT, timeout=300).returncode:
                raise RuntimeError(label + ' failed; see ' + str(private / (label + '.log')))

    server = worker = None
    try:
        pw = private / 'pw'
        pw.write_text(owner_key + '\n')
        run('init', [PG / 'initdb', '-D', data, '--username=cratectl_owner', '--auth=scram-sha-256', '--locale=C', '--encoding=UTF8', '--pwfile=' + str(pw)])
        pw.unlink()
        run('start', [PG / 'pg_ctl', '-D', data, '-l', private / 'postgres.log', '-o', f"-h 127.0.0.1 -p {pg_port} -c unix_socket_directories='' -c max_connections=24", 'start', '-w'])
        run('role', [PG / 'psql', '-qXAtw', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-p', str(pg_port), '-U', 'cratectl_owner', '-d', 'postgres'],
            {**env, 'PGPASSWORD': owner_key}, f"CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD '{runtime_key}';\n".encode())
        run('migrate', [bindir / 'cratectld', 'migrate'])
        run('provision', [bindir / 'cratectld', 'provision', '--tenant', 'soak', '--actor', 'operator', '--role', 'admin', '--token-file', private / 'admin.token', '--expires-in', f'{args.duration + 7200}s'])
        admin = (private / 'admin.token').read_text().strip()
        # The worker drains the events queue every mutation feeds; without it
        # the queue reaches its capacity and mutations are refused.
        run('provision-worker', [bindir / 'cratectld', 'provision', '--tenant', 'soak', '--actor', 'soak-worker', '--role', 'worker', '--token-file', private / 'worker.token',
                                 '--expires-in', f'{args.duration + 7200}s'])
        (private / 'identities.json').write_text(json.dumps({'token_files': [str(private / 'worker.token')]}) + '\n')
        log = (private / 'cratectld.log').open('xb')
        serve_env = {k: v for k, v in env.items() if k != 'CRATECTL_OWNER_DSN'}
        # The OTLP metrics file carries the Go runtime's memory gauges each
        # minute, so the report can tell live heap from memory the runtime
        # holds or has returned, which resident size alone cannot.
        otlp_metrics = private / 'otlp-metrics.jsonl'
        server = subprocess.Popen([bindir / 'cratectld', 'serve', '--dev-loopback-http', '--listen', f'127.0.0.1:{http_port}', '--public-url', f'http://127.0.0.1:{http_port}',
                                   '--objects', private / 'objects', '--pagination-key-file', private / 'pagination.key',
                                   '--otlp-metrics-file', otlp_metrics, '--otlp-interval', '1m'], env=serve_env, stdout=log, stderr=subprocess.STDOUT, cwd=private)
        worker = subprocess.Popen([bindir / 'cratectld', 'worker', '--identities', private / 'identities.json', '--objects', private / 'objects'],
                                  env=serve_env, stdout=(private / 'worker.log').open('xb'), stderr=subprocess.STDOUT, cwd=private)
        load = Load(http_port, admin, 1)
        for _ in range(200):
            try:
                if load.request('GET', '/health/ready')[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        status, body, _ = load.request('POST', '/api/v1/repositories', json.dumps({'name': 'soak', 'format': 'generic', 'mode': 'hosted', 'access': 'tenant'}).encode())
        if status != 201:
            raise RuntimeError(f'create repository: HTTP {status} {body[:200]!r}')
        stop = threading.Event()

        def paced(rate, fn):
            interval = 1.0 / rate
            next_at = time.monotonic()
            while not stop.is_set():
                fn()
                next_at += interval
                time.sleep(max(0.0, next_at - time.monotonic()))
        threads = [threading.Thread(target=paced, args=(args.publish_per_second, load.publish), daemon=True),
                   threading.Thread(target=paced, args=(args.reads_per_second / 2, load.read), daemon=True),
                   threading.Thread(target=paced, args=(args.reads_per_second / 2, load.read), daemon=True),
                   threading.Thread(target=paced, args=(0.2, load.page), daemon=True)]
        for t in threads:
            t.start()
        began = time.monotonic()
        while time.monotonic() - began < args.duration:
            time.sleep(min(60, max(1, args.duration - (time.monotonic() - began))))
            if server.poll() is not None:
                load.error(f'cratectld exited with status {server.returncode}')
                break
            if worker.poll() is not None:
                load.error(f'cratectld worker exited with status {worker.returncode}')
                break
            rss, fds = sample(server.pid)
            physical = footprint(server.pid)
            worker_rss, _ = sample(worker.pid)
            runtime_gauges = latest_runtime_gauges(otlp_metrics)
            backlog = None
            try:
                status, body, _ = load.request('GET', '/api/v1/jobs/queues')
                if status == 200:
                    backlog = {q['queue']: q['outstanding'] for q in json.loads(body)['items']}
            except (OSError, ValueError, KeyError):
                pass
            with load.lock:
                lat = sorted(load.latency)
                load.latency.clear()
                counts, errors = dict(load.counts), len(load.errors)
            report['samples'].append({'elapsed_seconds': round(time.monotonic() - began), 'rss_bytes': rss, 'open_files': fds, 'worker_rss_bytes': worker_rss,
                                      'footprint_bytes': physical, 'queue_outstanding': backlog, 'counts': counts, 'errors': errors, **runtime_gauges,
                                      'p50_ms': round(lat[len(lat) // 2] * 1000, 1) if lat else None, 'p99_ms': round(lat[int(len(lat) * 0.99)] * 1000, 1) if lat else None})
            report['errors'] = load.errors
            checkpoint()
        stop.set()
        for t in threads:
            t.join(timeout=60)
        samples = [s for s in report['samples'] if s['elapsed_seconds'] >= 600]
        hour = min(3600, max(60, args.duration // 4))
        first = [s for s in samples if s['elapsed_seconds'] <= 600 + hour]
        last = [s for s in samples if s['elapsed_seconds'] >= args.duration - hour]
        verdict = []
        if load.errors:
            verdict.append(f'{len(load.errors)} operation errors')
        if first and last and max(s['rss_bytes'] for s in last) > 1.5 * max(s['rss_bytes'] for s in first):
            verdict.append('resident memory grew more than 1.5x between the first and last windows')
        heap_first = [s['go_heap_objects_bytes'] for s in first if 'go_heap_objects_bytes' in s]
        heap_last = [s['go_heap_objects_bytes'] for s in last if 'go_heap_objects_bytes' in s]
        if heap_first and heap_last and max(heap_last) > 1.5 * max(heap_first):
            verdict.append('live heap grew more than 1.5x between the first and last windows')
        goroutines_first = [s['goroutines'] for s in first if 'goroutines' in s]
        goroutines_last = [s['goroutines'] for s in last if 'goroutines' in s]
        if goroutines_first and goroutines_last and max(goroutines_last) > max(goroutines_first) + 256:
            verdict.append('goroutines grew by more than 256 between the first and last windows')
        if first and last and max(s['open_files'] for s in last) > max(s['open_files'] for s in first) + 64:
            verdict.append('open files grew by more than 64')
        if not samples:
            verdict.append('no samples after the warm-up; run longer')
        backlogs = [s['queue_outstanding'].get('events', 0) for s in last if s.get('queue_outstanding')]
        if backlogs and min(backlogs) > 1000:
            verdict.append('the events backlog stayed above 1000 in the last window: the worker is not keeping up')
        if first and last and max(s['worker_rss_bytes'] for s in last) > 1.5 * max(s['worker_rss_bytes'] for s in first):
            verdict.append('worker resident memory grew more than 1.5x between the first and last windows')
        report.update(complete=True, finished_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), totals=load.counts,
                      published_objects=len(load.published), failures=verdict, passed=not verdict)
        checkpoint()
        print(json.dumps({'passed': not verdict, 'failures': verdict, 'totals': load.counts, 'samples': len(report['samples'])}))
        return 0 if not verdict else 1
    finally:
        if worker and worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(30)
            except subprocess.TimeoutExpired:
                worker.kill()
        if server and server.poll() is None:
            server.terminate()
            try:
                server.wait(30)
            except subprocess.TimeoutExpired:
                server.kill()
        if (data / 'postmaster.pid').exists():
            subprocess.run([PG / 'pg_ctl', '-D', data, 'stop', '-w', '-m', 'fast'], capture_output=True)
        for leftover in ('db', 'objects'):
            shutil.rmtree(private / leftover, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
