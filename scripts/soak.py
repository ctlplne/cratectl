#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Soak a candidate cratectld under steady mixed load (QUAL.SOAK24H).

Starts a private PostgreSQL and the candidate cratectld server and worker on
ephemeral loopback ports, so ordinary integration runs on 35432/38443 stay
free. By default it first seeds the standard profile's dataset as
scripts/profile_standard.py does (GOAL.md section 17): 100 tenants, each
with 10,000 version records, 1,000,000 in all, over objects of 1 KiB,
64 KiB and 1 MiB (80, 18 and 2 percent of the records). For --duration it
then drives a bounded mix in every tenant, each with its own credential and
its own pacing: publishing unique objects of the same size mix, reading back
random earlier publications and seeded versions and verifying their SHA-256
digests, and paging the listing. One tenant, tenant-000, offers
--heavy-share of every kind of operation; the others split the rest evenly.
The worker holds one credential per tenant.

Every minute it samples the server's and worker's resident memory, the
server's open files, physical footprint and Go runtime gauges (from its OTLP
metrics file), the heavy tenant's queue backlog and, in turn, ten other
tenants', and checkpoints a JSON report. When the load stops it waits up to
10 minutes for every tenant's queues to drain, then reads every tenant's
jobs.

The run fails on:
- any operation error or digest mismatch, a job that did not succeed, a
  worker notice other than a job running or succeeding, or a server panic;
- a high-water in the final window above 1.5 times the first window's for
  server resident memory, the live heap or worker resident memory (after a
  10-minute --warm-up; each window is an hour, or a quarter of a run shorter
  than four hours), goroutines growing by more than 256, or open files by
  more than 64;
- an events backlog above 1000 throughout the final window, or a tenant
  whose queues still hold jobs 10 minutes after the load stops;
- tenant starvation after the warm-up: a tenant that completed nothing;
  whose median response time, measured from each operation's scheduled
  start, is above 3 times the median over all tenants plus 25 ms; whose
  99th percentile is above 3 times the overall 99th percentile plus 250 ms;
  or whose median integrity delay, from requesting a publication to its
  integrity job finishing, is above 3 times the median over all tenants
  plus 5 seconds.

Credentials, the database and objects are removed afterwards; the logs and
the report remain. SIGTERM and SIGHUP stop a run with the same cleanup.

The soak runs for 2 hours: on 2026-12-19 the owner converted it from 24
hours (GOAL.md section 17), for want of compute. --tenants 1
--versions-per-tenant 0 --object-bytes 4096 repeats the earlier
single-tenant soak's load.

Usage: python3 -I scripts/soak.py --bin DIR --duration 2h --report PATH
"""
import argparse
from datetime import datetime
import hashlib
import http.client
import json
import math
import os
import pathlib
import platform
import random
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
PG = ROOT / '.cache/cratectl-conda-zst-pg-bin'
# The standard profile's object sizes and their shares of records, in percent
# (scripts/profile_standard.py).
SIZES = ((1024, 80), (64 << 10, 18), (1 << 20, 2))
REPOSITORY = 'pkgs'
DRAIN_SECONDS = 600
KINDS = ('publish', 'read', 'list')


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def duration(text):
    m = re.fullmatch(r'(\d+)([smh])', text)
    if not m:
        raise argparse.ArgumentTypeError('use a duration like 90s, 30m or 24h')
    return int(m.group(1)) * {'s': 1, 'm': 60, 'h': 3600}[m.group(2)]


def tenant_name(index):
    return f'tenant-{index:03d}'


def seeded_version(g):
    """Return seeded version g's path and the index in SIZES of its object,
    as seed_sql assigns them."""
    return f'/r/{REPOSITORY}/pkg-{g // 10}/1.{g % 10}/artifact.bin', 2 if g % 50 == 0 else 1 if g % 5 == 0 else 0


def seed_sql(tenant, seeds, versions):
    """The standard profile's version records for one tenant, as SQL: seeds
    holds the (digest, size) of each object in SIZES."""
    (a, sa), (b, sb), (c, sc) = seeds
    return f"""BEGIN; SELECT set_config('cratectl.tenant','{tenant}',true);
INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type)
SELECT '{tenant}','{REPOSITORY}','pkg-'||(g/10)||'/1.'||(g%10)||'/artifact.bin',
 CASE WHEN g%50=0 THEN '{c}' WHEN g%5=0 THEN '{b}' ELSE '{a}' END,
 CASE WHEN g%50=0 THEN {sc} WHEN g%5=0 THEN {sb} ELSE {sa} END,'application/octet-stream'
FROM generate_series(0,{versions - 1}) g; COMMIT;"""


def tenant_rates(total, tenants, heavy_share):
    """Each tenant's share of a total rate: the first takes heavy_share and
    the others split the rest evenly."""
    if tenants == 1:
        return [total]
    return [total * heavy_share] + [total * (1 - heavy_share) / (tenants - 1)] * (tenants - 1)


def percentile(values, q):
    """Nearest-rank percentile of a sorted list, or None for an empty one."""
    return values[min(len(values) - 1, int(len(values) * q))] if values else None


def stats(values):
    """Summarize a sorted list."""
    r = lambda v: None if v is None else round(v, 1)  # noqa: E731
    return {'n': len(values), 'p50': r(percentile(values, 0.5)), 'p95': r(percentile(values, 0.95)),
            'p99': r(percentile(values, 0.99)), 'max': r(values[-1] if values else None)}


class Tenant:
    def __init__(self, index, token, heavy):
        self.index, self.name, self.token, self.heavy = index, tenant_name(index), token, heavy
        self.seeds = []      # (digest, size) of each object in SIZES, once seeded
        self.published = []  # (path, digest)
        self.publish_times = {}  # path: wall-clock time its publication was requested
        self.records = []    # (kind, due, lag, took, ok): seconds; due from the start of the load
        self.job_states, self.integrity_delays = {}, []


def response_times(tenant, warm_up):
    """Milliseconds from each successful operation's scheduled start to its
    end, for operations scheduled after the warm-up, sorted."""
    return sorted((lag + took) * 1000 for _, due, lag, took, ok in tenant.records if ok and due >= warm_up)


def summarize(tenant, warm_up):
    """One tenant's operations scheduled after the warm-up, and its jobs."""
    after = [r for r in tenant.records if r[1] >= warm_up]
    return {'tenant': tenant.name, 'heavy': tenant.heavy,
            'operations': {k: sum(1 for r in after if r[0] == k and r[4]) for k in KINDS},
            'failed': sum(1 for r in after if not r[4]),
            'response_ms': stats(response_times(tenant, warm_up)),
            'latency_ms': stats(sorted(took * 1000 for _, _, _, took, ok in after if ok)),
            'max_lag_ms': round(max((lag * 1000 for _, _, lag, _, _ in after), default=0), 1),
            'job_states': tenant.job_states, 'integrity_delay_s': stats(tenant.integrity_delays)}


class Load:
    def __init__(self, port, tenants, versions, object_bytes, seed):
        self.port, self.tenants, self.versions, self.object_bytes = port, tenants, versions, object_bytes
        self.lock = threading.Lock()
        self.counts = dict.fromkeys(KINDS, 0)
        self.errors, self.error_count = [], 0
        self.latency = []  # (heavy, seconds) since the last sample
        self.random = random.Random(seed)
        self.sequence = 0

    def request(self, method, path, token, body=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        headers = {'Authorization': 'Bearer ' + token}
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
            self.error_count += 1
            if len(self.errors) < 200:
                self.errors.append({'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'error': what})

    def size(self):
        if self.object_bytes:
            return self.object_bytes
        with self.lock:
            roll = self.random.randrange(100)
        for size, share in SIZES:
            if roll < share:
                return size
            roll -= share
        raise AssertionError('the size shares must sum to 100')

    def publish(self, t):
        """Publish one new object; return (success, seconds)."""
        with self.lock:
            self.sequence += 1
            n = self.sequence
        body = os.urandom(self.size())
        path = f'/r/{REPOSITORY}/soak/{n // 1000}/{n}.bin'
        requested = time.time()
        try:
            status, _, took = self.request('PUT', path, t.token, body)
        except Exception as e:  # noqa: BLE001 - any failure is a soak error
            self.error(f'{t.name} publish {path}: {e}')
            return False, None
        if status != 201:
            self.error(f'{t.name} publish {path}: HTTP {status}')
            return False, took
        with self.lock:
            t.published.append((path, hashlib.sha256(body).hexdigest()))
            t.publish_times[path] = requested
            self.counts['publish'] += 1
        return True, took

    def target(self, t):
        """Choose what to read: one of t's earlier publications or, half the
        time when its tenant is seeded, a seeded version; None if neither."""
        with self.lock:
            if t.published and (not t.seeds or self.random.random() < 0.5):
                return self.random.choice(t.published)
            if not t.seeds:
                return None
            g = self.random.randrange(self.versions)
        path, k = seeded_version(g)
        return path, t.seeds[k][0]

    def read(self, t):
        """Read and verify one object; (None, None) if there is none yet."""
        chosen = self.target(t)
        if chosen is None:
            return None, None
        path, digest = chosen
        try:
            status, data, took = self.request('GET', path, t.token)
        except Exception as e:  # noqa: BLE001
            self.error(f'{t.name} read {path}: {e}')
            return False, None
        if status != 200 or hashlib.sha256(data).hexdigest() != digest:
            self.error(f'{t.name} read {path}: HTTP {status}, digest {"mismatch" if status == 200 else "-"}')
            return False, took
        with self.lock:
            self.counts['read'] += 1
        return True, took

    def page(self, t):
        """List the repository's first page; (None, None) if it is empty."""
        with self.lock:
            if not t.published and not t.seeds:
                return None, None
        try:
            status, data, took = self.request('GET', f'/api/v1/repositories/{REPOSITORY}/artifacts?limit=50', t.token)
        except Exception as e:  # noqa: BLE001
            self.error(f'{t.name} list: {e}')
            return False, None
        try:
            items = json.loads(data).get('items') if status == 200 else None
        except ValueError:
            items = None
        if not items:
            self.error(f'{t.name} list: HTTP {status}')
            return False, took
        with self.lock:
            self.counts['list'] += 1
        return True, took

    def drive(self, t, kind, rate, began, stop, rng):
        """Run kind for t at rate per second from began until stop, recording
        each operation's lag behind its scheduled start and its latency."""
        operation = {'publish': self.publish, 'read': self.read, 'list': self.page}[kind]
        interval = 1.0 / rate
        due = began + rng.uniform(0, interval)
        while not stop.is_set():
            wait = due - time.monotonic()
            if wait > 0 and stop.wait(wait):
                break
            started = time.monotonic()
            ok, took = operation(t)
            if ok is not None:
                with self.lock:
                    t.records.append((kind, due - began, started - due, took or 0.0, ok))
                    if ok:
                        self.latency.append((t.heavy, took))
            due += interval

    def queues(self, t):
        """Return t's outstanding jobs by queue, or None if unavailable."""
        try:
            status, body, _ = self.request('GET', '/api/v1/jobs/queues', t.token)
            if status == 200:
                return {q['queue']: q['outstanding'] for q in json.loads(body)['items']}
        except (OSError, ValueError, KeyError):
            pass
        return None

    def drain(self, deadline):
        """Wait up to deadline seconds for every tenant's queues to empty."""
        started, pending, last = time.monotonic(), {t.name: t for t in self.tenants}, {}
        while pending and time.monotonic() - started < deadline:
            for name, t in list(pending.items()):
                outstanding = self.queues(t)
                if outstanding is not None:
                    last[name] = outstanding
                    if not any(outstanding.values()):
                        del pending[name]
            if pending:
                time.sleep(5)
        return {'seconds': round(time.monotonic() - started, 1), 'undrained': {name: last.get(name) for name in sorted(pending)}}

    def jobs(self, t, since):
        """Count t's jobs by state, and keep the delay from requesting each
        publication after since to its integrity job finishing at the first
        attempt. A job's available time is not its enqueue time: completion
        moves it."""
        after = ''
        for _ in range(10000):
            status, body, _ = self.request('GET', '/api/v1/jobs?limit=1000' + ('&after=' + urllib.parse.quote(after, safe='') if after else ''), t.token)
            if status != 200:
                raise RuntimeError(f'{t.name} jobs: HTTP {status}')
            page = json.loads(body)
            for job in page['items']:
                t.job_states[job['state']] = t.job_states.get(job['state'], 0) + 1
                target = job.get('target') if isinstance(job.get('target'), dict) else {}
                requested = t.publish_times.get(f"/r/{target.get('repository')}/{target.get('path')}")
                if job['queue'] == 'integrity' and job['state'] == 'succeeded' and job.get('attempts') == 1 and job.get('finished_at') and requested and requested >= since:
                    t.integrity_delays.append(datetime.fromisoformat(job['finished_at']).timestamp() - requested)
            after = page.get('next') or ''
            if not after:
                break
        t.integrity_delays.sort()


def sample(pid):
    """Return a process's resident memory and open files."""
    proc = pathlib.Path(f'/proc/{pid}')
    if proc.is_dir():
        rss = 0
        for line in (proc / 'status').read_text().splitlines():
            if line.startswith('VmRSS:'):
                rss = int(line.split()[1]) * 1024
        return rss, len(os.listdir(proc / 'fd'))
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


def host():
    info = {'platform': f'{platform.system()} {platform.machine()}', 'logical_cpus': os.cpu_count()}
    if sys.platform == 'darwin':
        info['cpu'] = subprocess.run(['sysctl', '-n', 'machdep.cpu.brand_string'], capture_output=True, text=True).stdout.strip()
        info['memory_bytes'] = int(subprocess.run(['sysctl', '-n', 'hw.memsize'], capture_output=True, text=True).stdout or 0)
        return info
    try:
        with open('/proc/cpuinfo') as f:
            info['cpu'] = next((line.split(':', 1)[1].strip() for line in f if line.startswith('model name')), None)
        with open('/proc/meminfo') as f:
            info['memory_bytes'] = next((int(line.split()[1]) * 1024 for line in f if line.startswith('MemTotal:')), None)
    except OSError:
        pass
    return info


def notices(path):
    """Count the worker's notices by state."""
    counts = {}
    with open(path, errors='replace') as f:
        for line in f:
            try:
                state = json.loads(line).get('state') or 'unknown'
            except (ValueError, AttributeError):
                state = 'unparsed'
            counts[state] = counts.get(state, 0) + 1
    return counts


def postgres_log(path):
    """Count PostgreSQL's ERROR, FATAL and PANIC lines; keep the first few."""
    counts, first = {}, []
    with open(path, errors='replace') as f:
        for line in f:
            m = re.search(r'\b(ERROR|FATAL|PANIC):\s+(.*)', line)
            if m:
                counts[m.group(1)] = counts.get(m.group(1), 0) + 1
                if len(first) < 5:
                    first.append(m.group(0)[:300])
    return {'counts': counts, 'first': first}


def judge(report, duration, warm_up):
    """Return the run's failures, from its report."""
    failures = []
    if report.get('error_count'):
        failures.append(f"{report['error_count']} operation errors")
    samples = [s for s in report['samples'] if s['elapsed_seconds'] >= warm_up]
    window = min(3600, max(60, duration // 4))
    first = [s for s in samples if s['elapsed_seconds'] <= warm_up + window]
    last = [s for s in samples if s['elapsed_seconds'] >= duration - window]
    if not samples:
        failures.append('no samples after the warm-up; run longer')
    for key, label in (('rss_bytes', 'resident memory'), ('go_heap_objects_bytes', 'live heap'), ('worker_rss_bytes', 'worker resident memory')):
        a, b = [s[key] for s in first if s.get(key) is not None], [s[key] for s in last if s.get(key) is not None]
        if a and b and max(b) > 1.5 * max(a):
            failures.append(f'{label} grew more than 1.5x between the first and last windows')
    a, b = [s['goroutines'] for s in first if 'goroutines' in s], [s['goroutines'] for s in last if 'goroutines' in s]
    if a and b and max(b) > max(a) + 256:
        failures.append('goroutines grew by more than 256 between the first and last windows')
    if first and last and max(s['open_files'] for s in last) > max(s['open_files'] for s in first) + 64:
        failures.append('open files grew by more than 64')
    backlogs = [s['queue_outstanding'].get('events', 0) for s in last if s.get('queue_outstanding')]
    if backlogs and min(backlogs) > 1000:
        failures.append('the events backlog stayed above 1000 in the last window: the worker is not keeping up')
    bad = {k: v for k, v in report.get('worker_notices', {}).items() if k not in ('running', 'succeeded')}
    if bad:
        failures.append('worker notices other than running and succeeded: ' + ', '.join(f'{v} {k}' for k, v in sorted(bad.items())))
    if report.get('server_panics'):
        failures.append(f"{report['server_panics']} server panics")
    drain = report.get('drain')
    if drain is None:
        failures.append('the queues were not checked after the load stopped')
    elif drain['undrained']:
        failures.append(f"{len(drain['undrained'])} tenants still had queued jobs {DRAIN_SECONDS} seconds after the load stopped: " + ', '.join(sorted(drain['undrained'])[:10]))
    overall = report.get('overall') or {}
    response, delay = overall.get('response_ms') or {}, overall.get('integrity_delay_s') or {}
    for t in report.get('tenants', []):
        if t['job_states'] and any(k != 'succeeded' for k in t['job_states']):
            failures.append(f"{t['tenant']} has jobs that did not succeed: {t['job_states']}")
        r, j = t['response_ms'], t['integrity_delay_s']
        if not r['n']:
            failures.append(f"tenant starvation: {t['tenant']} completed no operation after the warm-up")
            continue
        if r['p50'] > 3 * response['p50'] + 25:
            failures.append(f"tenant starvation: {t['tenant']}'s median response {r['p50']} ms is above 3 times the overall {response['p50']} ms plus 25 ms")
        if r['p99'] > 3 * response['p99'] + 250:
            failures.append(f"tenant starvation: {t['tenant']}'s 99th percentile response {r['p99']} ms is above 3 times the overall {response['p99']} ms plus 250 ms")
        if j['n'] and delay.get('n') and j['p50'] > 3 * delay['p50'] + 5:
            failures.append(f"tenant starvation: {t['tenant']}'s median integrity delay {j['p50']} s is above 3 times the overall {delay['p50']} s plus 5 s")
    return failures


def stop_on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', required=True)
    parser.add_argument('--duration', type=duration, default=duration('2h'))
    parser.add_argument('--warm-up', type=duration, default=duration('10m'), help='samples and operations before this are left out of the verdict; shorten it only for checks of the harness')
    parser.add_argument('--report', required=True)
    parser.add_argument('--pg-bin', default=str(PG), help='PostgreSQL 16 binaries')
    parser.add_argument('--tenants', type=int, default=100, help='standard profile: 100')
    parser.add_argument('--versions-per-tenant', type=int, default=10000, help='seeded version records per tenant; standard profile: 10000 (1,000,000 in all)')
    parser.add_argument('--heavy-share', type=float, default=0.5, help="tenant-000's share of every kind of operation")
    parser.add_argument('--object-bytes', type=int, default=0, help="published objects' size; 0 (the default) is the standard profile's mix")
    parser.add_argument('--publish-per-second', type=float, default=2.0)
    parser.add_argument('--reads-per-second', type=float, default=8.0)
    parser.add_argument('--list-every-seconds', type=float, default=5.0)
    args = parser.parse_args()
    if not 1 <= args.tenants <= 1000 or args.versions_per_tenant < 0 or not 0 < args.heavy_share < 1 or args.object_bytes < 0 or args.object_bytes > 8 << 20 \
            or min(args.publish_per_second, args.reads_per_second, args.list_every_seconds) <= 0 or args.warm_up >= args.duration:
        parser.error('use 1-1000 tenants, a heavy share between 0 and 1, objects up to 8 MiB, positive rates and a warm-up shorter than the run')
    signal.signal(signal.SIGTERM, stop_on_signal)
    signal.signal(signal.SIGHUP, stop_on_signal)
    bindir, pg = pathlib.Path(args.bin).resolve(), pathlib.Path(args.pg_bin).resolve()
    os.umask(0o077)
    private = pathlib.Path(tempfile.mkdtemp(prefix='cratectl-soak-', dir=ROOT / '.private'))
    tokens = private / 'tokens'
    tokens.mkdir()
    pg_port, http_port = free_port(), free_port()
    owner_key, runtime_key = secrets.token_hex(24), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CRATECTL_', 'PG'))}
    env.update(CRATECTL_OWNER_DSN=f'postgres://cratectl_owner:{owner_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable',
               CRATECTL_DSN=f'postgres://cratectl_app:{runtime_key}@127.0.0.1:{pg_port}/postgres?sslmode=disable')
    data = private / 'db'
    candidate = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    report = {'candidate': candidate, 'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'planned_seconds': args.duration, 'warm_up_seconds': args.warm_up,
              'host': host(),
              'topology': 'one candidate cratectld serve (dev loopback HTTP) and cratectld worker with one credential per tenant, as the install guide runs them, '
                          'each with GOMAXPROCS=8 (the standard profile\'s vCPUs), and a private PostgreSQL 16 (shared_buffers 1 GB, 64 connections) on ephemeral loopback ports, all on one host',
              'load': {'tenants': args.tenants, 'heavy_tenant': tenant_name(0), 'heavy_share': args.heavy_share if args.tenants > 1 else 1.0,
                       'publish_per_second': args.publish_per_second, 'reads_per_second': args.reads_per_second, 'list_every_seconds': args.list_every_seconds,
                       'object_bytes': args.object_bytes or 'standard mix: 80% 1 KiB, 18% 64 KiB, 2% 1 MiB',
                       'reads': 'random earlier publications of the tenant and, half the time when seeded, random seeded versions; every digest verified'},
              'samples': [], 'complete': False}
    report_path = pathlib.Path(args.report)

    def checkpoint():
        tmp = report_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(report, indent=1) + '\n')
        tmp.replace(report_path)

    def run(label, argv, log=None):
        path = private / ((log or label) + '.log')
        with path.open('ab' if log else 'xb') as out:
            if log:
                out.write(f'== {label}\n'.encode())
                out.flush()
            if subprocess.run(argv, env=env, stdout=out, stderr=subprocess.STDOUT, timeout=300).returncode:
                raise RuntimeError(label + ' failed; see ' + str(path))

    def sql(text):
        return subprocess.run([pg / 'psql', '-qXAtw', '-v', 'ON_ERROR_STOP=1', '-h', '127.0.0.1', '-p', str(pg_port), '-U', 'cratectl_owner', '-d', 'postgres'],
                              env={**env, 'PGPASSWORD': owner_key}, input=text, capture_output=True, text=True, check=True, timeout=900).stdout.strip()

    server = worker = None
    stop = threading.Event()
    try:
        pw = private / 'pw'
        pw.write_text(owner_key + '\n')
        run('init', [pg / 'initdb', '-D', data, '--username=cratectl_owner', '--auth=scram-sha-256', '--locale=C', '--encoding=UTF8', '--pwfile=' + str(pw)])
        pw.unlink()
        run('start', [pg / 'pg_ctl', '-D', data, '-l', private / 'postgres.log', '-o',
                      f"-h 127.0.0.1 -p {pg_port} -c unix_socket_directories='' -c max_connections=64 -c shared_buffers=1GB", 'start', '-w'])
        sql(f"CREATE ROLE cratectl_app LOGIN NOSUPERUSER NOINHERIT NOBYPASSRLS PASSWORD '{runtime_key}';\n")
        run('migrate', [bindir / 'cratectld', 'migrate'])
        expires = f'{args.duration + DRAIN_SECONDS + 7200}s'
        tenants, worker_tokens = [], []
        for n in range(args.tenants):
            admin, work = tokens / f'{tenant_name(n)}.admin', tokens / f'{tenant_name(n)}.worker'
            run(f'admin {tenant_name(n)}', [bindir / 'cratectld', 'provision', '--tenant', tenant_name(n), '--actor', 'operator', '--role', 'admin', '--token-file', admin, '--expires-in', expires], 'provision')
            # The worker drains the events queue every mutation feeds; without
            # it the queue reaches its capacity and mutations are refused.
            run(f'worker {tenant_name(n)}', [bindir / 'cratectld', 'provision', '--tenant', tenant_name(n), '--actor', 'soak-worker', '--role', 'worker', '--token-file', work, '--expires-in', expires], 'provision')
            tenants.append(Tenant(n, admin.read_text().strip(), n == 0 and args.tenants > 1))
            worker_tokens.append(str(work))
        (private / 'identities.json').write_text(json.dumps({'token_files': worker_tokens}) + '\n')
        log = (private / 'cratectld.log').open('xb')
        serve_env = {**{k: v for k, v in env.items() if k != 'CRATECTL_OWNER_DSN'}, 'GOMAXPROCS': '8'}
        # The OTLP metrics file carries the Go runtime's memory gauges each
        # minute, so the report can tell live heap from memory the runtime
        # holds or has returned, which resident size alone cannot.
        otlp_metrics = private / 'otlp-metrics.jsonl'
        server = subprocess.Popen([bindir / 'cratectld', 'serve', '--dev-loopback-http', '--listen', f'127.0.0.1:{http_port}', '--public-url', f'http://127.0.0.1:{http_port}',
                                   '--objects', private / 'objects', '--pagination-key-file', private / 'pagination.key',
                                   '--otlp-metrics-file', otlp_metrics, '--otlp-interval', '1m'], env=serve_env, stdout=log, stderr=subprocess.STDOUT, cwd=private)
        worker = subprocess.Popen([bindir / 'cratectld', 'worker', '--identities', private / 'identities.json', '--objects', private / 'objects'],
                                  env=serve_env, stdout=(private / 'worker.log').open('xb'), stderr=subprocess.STDOUT, cwd=private)
        load = Load(http_port, tenants, args.versions_per_tenant, args.object_bytes, 1)
        for _ in range(200):
            try:
                if load.request('GET', '/health/ready', tenants[0].token)[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        for t in tenants:
            status, body, _ = load.request('POST', '/api/v1/repositories', t.token,
                                           json.dumps({'name': REPOSITORY, 'format': 'generic', 'mode': 'hosted', 'access': 'tenant'}).encode())
            if status != 201:
                raise RuntimeError(f'{t.name} create repository: HTTP {status} {body[:200]!r}')
        if args.versions_per_tenant:
            started = time.monotonic()
            for t in tenants:
                for i, (size, _) in enumerate(SIZES):
                    body = os.urandom(size)
                    status, _, _ = load.request('PUT', f'/r/{REPOSITORY}/seed/{i}.bin', t.token, body)
                    if status != 201:
                        raise RuntimeError(f'{t.name} seed object {i}: HTTP {status}')
                    t.seeds.append((hashlib.sha256(body).hexdigest(), size))
                sql(seed_sql(t.name, t.seeds, args.versions_per_tenant))
            sql('ANALYZE cratectl.artifacts;')
            report['dataset'] = {'artifact_versions': int(sql('SELECT count(*) FROM cratectl.artifacts')), 'tenants': args.tenants,
                                 'versions_per_tenant': args.versions_per_tenant, 'size_mix': '80% 1 KiB, 18% 64 KiB, 2% 1 MiB',
                                 'seed_seconds': round(time.monotonic() - started, 1), 'database_bytes': int(sql("SELECT pg_database_size('postgres')"))}
        else:
            report['dataset'] = {'artifact_versions': 0, 'tenants': args.tenants}
        checkpoint()
        began, began_wall = time.monotonic(), time.time()
        threads = []
        for kind, total in (('publish', args.publish_per_second), ('read', args.reads_per_second), ('list', 1 / args.list_every_seconds)):
            for t, rate in zip(tenants, tenant_rates(total, args.tenants, args.heavy_share)):
                count = max(1, math.ceil(rate / 4))
                for n in range(count):
                    threads.append(threading.Thread(target=load.drive, args=(t, kind, rate / count, began, stop, random.Random(f'{t.name}/{kind}/{n}')), daemon=True))
        for thread in threads:
            thread.start()
        quiet, rotation = [t for t in tenants if not t.heavy], 0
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
            backlog = load.queues(tenants[0])
            quiet_backlog = None
            if quiet and tenants[0].heavy:
                quiet_backlog = {}
                for t in (quiet[(rotation + k) % len(quiet)] for k in range(min(10, len(quiet)))):
                    for queue, outstanding in (load.queues(t) or {}).items():
                        quiet_backlog[queue] = max(quiet_backlog.get(queue, 0), outstanding)
                rotation = (rotation + 10) % len(quiet)
            with load.lock:
                lat, load.latency = load.latency, []
                counts, errors = dict(load.counts), load.error_count
            every = sorted(s for _, s in lat)
            heavy = sorted(s for h, s in lat if h)
            light = sorted(s for h, s in lat if not h)
            ms = lambda values, q: round(percentile(values, q) * 1000, 1) if values else None  # noqa: E731
            report['samples'].append({'elapsed_seconds': round(time.monotonic() - began), 'rss_bytes': rss, 'open_files': fds, 'worker_rss_bytes': worker_rss,
                                      'footprint_bytes': physical, 'queue_outstanding': backlog, 'quiet_queue_outstanding_max': quiet_backlog, 'counts': counts, 'errors': errors,
                                      **runtime_gauges, 'p50_ms': ms(every, 0.5), 'p99_ms': ms(every, 0.99),
                                      'heavy_p99_ms': ms(heavy, 0.99) if quiet_backlog is not None else None, 'quiet_p99_ms': ms(light, 0.99) if quiet_backlog is not None else None})
            report['errors'], report['error_count'] = load.errors, load.error_count
            checkpoint()
        stop.set()
        deadline = time.monotonic() + 60
        for thread in threads:
            thread.join(timeout=max(0.1, deadline - time.monotonic()))
        if server.poll() is None and worker.poll() is None:
            report['drain'] = load.drain(DRAIN_SECONDS)
            for t in tenants:
                try:
                    load.jobs(t, began_wall + args.warm_up)
                except (OSError, ValueError, KeyError, RuntimeError) as e:
                    load.error(f'{t.name} jobs: {e}')
            report['worker_notices'] = notices(private / 'worker.log')
        report['server_panics'] = sum(line.count('panic') for line in (private / 'cratectld.log').read_text(errors='replace').splitlines())
        report['postgres_log'] = postgres_log(private / 'postgres.log')
        report['tenants'] = [summarize(t, args.warm_up) for t in tenants]
        report['overall'] = {'response_ms': stats(sorted(v for t in tenants for v in response_times(t, args.warm_up))),
                             'integrity_delay_s': stats(sorted(v for t in tenants for v in t.integrity_delays))}
        report['errors'], report['error_count'] = load.errors, load.error_count
        failures = judge(report, args.duration, args.warm_up)
        report.update(complete=True, finished_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), totals=load.counts,
                      published_objects=sum(len(t.published) for t in tenants), failures=failures, passed=not failures)
        checkpoint()
        print(json.dumps({'passed': not failures, 'failures': failures, 'totals': load.counts, 'samples': len(report['samples'])}))
        return 0 if not failures else 1
    except SystemExit as e:
        report['stopped'] = {'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'status': e.code}
        checkpoint()
        raise
    except Exception as e:
        report['aborted'] = {'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'error': repr(e)[:500]}
        checkpoint()
        raise
    finally:
        stop.set()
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
            subprocess.run([pg / 'pg_ctl', '-D', data, 'stop', '-w', '-m', 'fast'], capture_output=True)
        for leftover in ('db', 'objects', 'tokens'):
            shutil.rmtree(private / leftover, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
