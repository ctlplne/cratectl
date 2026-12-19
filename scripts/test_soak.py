#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Tests for the soak harness's dataset, load arithmetic and verdict."""
import copy
import json
import pathlib
import tempfile
import unittest
import urllib.parse

import soak


def tenant_summary(name, heavy=False, p50=10.0, p99=50.0, delay=0.3, states=None):
    return {'tenant': name, 'heavy': heavy, 'operations': {'publish': 60, 'read': 240, 'list': 6}, 'failed': 0,
            'response_ms': {'n': 306, 'p50': p50, 'p95': p99 * 0.8, 'p99': p99, 'max': p99 * 2},
            'latency_ms': {'n': 306, 'p50': p50, 'p95': p99 * 0.8, 'p99': p99, 'max': p99 * 2}, 'max_lag_ms': 1.0,
            'job_states': states or {'succeeded': 120}, 'integrity_delay_s': {'n': 120, 'p50': delay, 'p95': delay * 2, 'p99': delay * 3, 'max': delay * 4}}


def fair_report(tenants=5):
    samples = [{'elapsed_seconds': s, 'rss_bytes': 45 << 20, 'go_heap_objects_bytes': 14 << 20, 'worker_rss_bytes': 42 << 20, 'goroutines': 23,
                'open_files': 16, 'queue_outstanding': {'events': 1, 'integrity': 0, 'maintenance': 0}} for s in range(60, 7201, 60)]
    return {'samples': samples, 'error_count': 0, 'worker_notices': {'running': 600, 'succeeded': 600}, 'server_panics': 0,
            'drain': {'seconds': 5.0, 'undrained': {}},
            'tenants': [tenant_summary(soak.tenant_name(n), heavy=n == 0) for n in range(tenants)],
            'overall': {'response_ms': {'n': 1530, 'p50': 10.0, 'p99': 50.0}, 'integrity_delay_s': {'n': 600, 'p50': 0.3}}}


def judge(report):
    return soak.judge(report, 7200, 600)


class DatasetTest(unittest.TestCase):
    def test_seeded_versions_match_the_seed_sql_and_the_size_mix(self):
        seeds = [('a' * 64, 1024), ('b' * 64, 64 << 10), ('c' * 64, 1 << 20)]
        text = soak.seed_sql('tenant-007', seeds, 10000)
        self.assertIn("CASE WHEN g%50=0 THEN '" + 'c' * 64 + "' WHEN g%5=0 THEN '" + 'b' * 64 + "' ELSE '" + 'a' * 64 + "' END", text)
        self.assertIn("set_config('cratectl.tenant','tenant-007',true)", text)
        self.assertIn('generate_series(0,9999)', text)
        counts = [0, 0, 0]
        for g in range(10000):
            path, k = soak.seeded_version(g)
            counts[k] += 1
            self.assertEqual(path, f'/r/pkgs/pkg-{g // 10}/1.{g % 10}/artifact.bin')
        self.assertEqual(counts, [100 * share for _, share in soak.SIZES])

    def test_published_sizes_follow_the_standard_mix_unless_fixed(self):
        load = soak.Load(0, [], 0, 0, 7)
        sizes = [load.size() for _ in range(20000)]
        for size, share in soak.SIZES:
            self.assertAlmostEqual(sizes.count(size) / len(sizes), share / 100, delta=0.015)
        self.assertEqual({soak.Load(0, [], 0, 4096, 7).size() for _ in range(100)}, {4096})

    def test_reads_choose_publications_and_seeded_versions(self):
        load = soak.Load(0, [], 1000, 0, 3)
        t = soak.Tenant(1, 'token', False)
        self.assertIsNone(load.target(t))
        t.seeds = [('a' * 64, 1024), ('b' * 64, 64 << 10), ('c' * 64, 1 << 20)]
        path, digest = load.target(t)
        g = None
        for candidate in range(1000):
            if soak.seeded_version(candidate)[0] == path:
                g = candidate
        self.assertIsNotNone(g)
        self.assertEqual(digest, t.seeds[soak.seeded_version(g)[1]][0])
        t.published = [('/r/pkgs/soak/0/1.bin', 'd' * 64)]
        chosen = [load.target(t) for _ in range(2000)]
        share = sum(1 for c in chosen if c == t.published[0]) / len(chosen)
        self.assertAlmostEqual(share, 0.5, delta=0.05)
        t.seeds = []
        self.assertEqual({load.target(t) for _ in range(20)}, {t.published[0]})


class LoadArithmeticTest(unittest.TestCase):
    def test_tenant_rates_give_the_heavy_tenant_its_share(self):
        self.assertEqual(soak.tenant_rates(8.0, 1, 0.5), [8.0])
        rates = soak.tenant_rates(8.0, 100, 0.5)
        self.assertEqual(len(rates), 100)
        self.assertAlmostEqual(rates[0], 4.0)
        self.assertAlmostEqual(sum(rates[1:]), 4.0)
        self.assertEqual(len(set(rates[1:])), 1)

    def test_response_time_counts_lag_and_leaves_out_the_warm_up(self):
        t = soak.Tenant(2, 'token', False)
        t.records = [('read', 100.0, 0.0, 0.010, True), ('read', 700.0, 0.5, 0.010, True), ('read', 800.0, 0.0, 0.020, True), ('publish', 900.0, 0.0, 0.030, False)]
        self.assertEqual([round(v, 3) for v in soak.response_times(t, 600)], [20.0, 510.0])
        summary = soak.summarize(t, 600)
        self.assertEqual(summary['operations'], {'publish': 0, 'read': 2, 'list': 0})
        self.assertEqual(summary['failed'], 1)
        self.assertEqual(summary['max_lag_ms'], 500.0)
        self.assertEqual(summary['response_ms']['n'], 2)

    def test_percentile_is_nearest_rank(self):
        values = list(range(1, 101))
        self.assertEqual(soak.percentile(values, 0.5), 51)
        self.assertEqual(soak.percentile(values, 0.99), 100)
        self.assertIsNone(soak.percentile([], 0.5))


class JudgeTest(unittest.TestCase):
    def test_a_fair_run_passes(self):
        self.assertEqual(judge(fair_report()), [])

    def test_one_tenant_is_its_own_baseline(self):
        report = fair_report(1)
        self.assertEqual(judge(report), [])

    def test_a_slow_tenant_is_starved(self):
        report = fair_report()
        report['tenants'][3] = tenant_summary('tenant-003', p50=56.0)
        failures = judge(report)
        self.assertEqual(len(failures), 1)
        self.assertIn("tenant-003's median response 56.0 ms", failures[0])
        report['tenants'][3] = tenant_summary('tenant-003', p50=55.0)
        self.assertEqual(judge(report), [])

    def test_a_tenant_starved_in_its_tail_fails(self):
        report = fair_report()
        report['tenants'][2] = tenant_summary('tenant-002', p99=401.0)
        self.assertIn("tenant-002's 99th percentile response", judge(report)[0])

    def test_a_tenant_whose_integrity_jobs_wait_fails(self):
        report = fair_report()
        report['tenants'][4] = tenant_summary('tenant-004', delay=6.0)
        self.assertIn("tenant-004's median integrity delay 6.0 s", judge(report)[0])
        report['tenants'][4] = tenant_summary('tenant-004', delay=5.9)
        self.assertEqual(judge(report), [])

    def test_a_tenant_that_completed_nothing_fails(self):
        report = fair_report()
        report['tenants'][1]['response_ms'] = {'n': 0, 'p50': None, 'p95': None, 'p99': None, 'max': None}
        self.assertEqual(judge(report), ['tenant starvation: tenant-001 completed no operation after the warm-up'])

    def test_undrained_queues_and_missing_drain_fail(self):
        report = fair_report()
        report['drain'] = {'seconds': 600.0, 'undrained': {'tenant-003': {'events': 4, 'integrity': 0}}}
        self.assertIn('1 tenants still had queued jobs 600 seconds after the load stopped: tenant-003', judge(report))
        del report['drain']
        self.assertIn('the queues were not checked after the load stopped', judge(report))

    def test_jobs_and_notices_that_did_not_succeed_fail(self):
        report = fair_report()
        report['tenants'][2] = tenant_summary('tenant-002', states={'succeeded': 119, 'failed': 1})
        report['worker_notices'] = {'running': 600, 'succeeded': 599, 'queue_unavailable': 1}
        failures = judge(report)
        self.assertIn('worker notices other than running and succeeded: 1 queue_unavailable', failures)
        self.assertTrue(any('tenant-002 has jobs that did not succeed' in f for f in failures))

    def test_errors_panics_and_growth_fail(self):
        report = fair_report()
        report['error_count'] = 3
        report['server_panics'] = 1
        for s in report['samples']:
            if s['elapsed_seconds'] >= 5400:
                s['rss_bytes'] = 68 << 20
                s['goroutines'] = 300
                s['queue_outstanding'] = {'events': 1001}
        failures = judge(report)
        for expected in ('3 operation errors', '1 server panics', 'resident memory grew more than 1.5x between the first and last windows',
                         'goroutines grew by more than 256 between the first and last windows',
                         'the events backlog stayed above 1000 in the last window: the worker is not keeping up'):
            self.assertIn(expected, failures)
        quiet = copy.deepcopy(fair_report())
        quiet['samples'] = [s for s in quiet['samples'] if s['elapsed_seconds'] < 600]
        self.assertIn('no samples after the warm-up; run longer', judge(quiet))


class JobsTest(unittest.TestCase):
    def test_integrity_delays_follow_publications_across_pages(self):
        load = soak.Load(0, [], 0, 0, 1)
        t = soak.Tenant(0, 'token', True)
        t.publish_times = {'/r/pkgs/soak/0/1.bin': 1000.0, '/r/pkgs/soak/0/2.bin': 1001.0, '/r/pkgs/soak/0/3.bin': 500.0}

        def job(path, finished, queue='integrity', state='succeeded', attempts=1):
            return {'queue': queue, 'state': state, 'attempts': attempts, 'finished_at': finished, 'available_at': finished,
                    'target': {'repository': 'pkgs', 'path': path, 'digest': 'a' * 64, 'size': 1024}}
        pages = {'': {'items': [job('soak/0/1.bin', '1970-01-01T00:16:41.25Z'), job('soak/0/1.bin', '1970-01-01T00:16:41Z', queue='events'),
                                job('soak/0/3.bin', '1970-01-01T00:08:21Z')], 'next': 'c/1'},
                 'c/1': {'items': [job('soak/0/2.bin', '1970-01-01T00:16:44.5Z'), job('soak/0/2.bin', '1970-01-01T00:16:50Z', attempts=2),
                                   job('soak/0/9.bin', '1970-01-01T00:16:50Z', state='failed', attempts=3)], 'next': None}}
        paths = []

        def request(method, path, token, body=None):
            paths.append(path)
            after = urllib.parse.parse_qs(urllib.parse.urlparse(path).query).get('after', [''])[0]
            return 200, json.dumps(pages[after]).encode(), 0.001
        load.request = request
        load.jobs(t, 900.0)
        self.assertEqual(paths, ['/api/v1/jobs?limit=1000', '/api/v1/jobs?limit=1000&after=c%2F1'])
        self.assertEqual(t.job_states, {'succeeded': 5, 'failed': 1})
        self.assertEqual(t.integrity_delays, [1.25, 3.5])


class LogTest(unittest.TestCase):
    def test_notices_and_postgres_log_are_counted(self):
        with tempfile.TemporaryDirectory() as d:
            worker = pathlib.Path(d) / 'worker.log'
            worker.write_text('{"state":"running"}\n{"state":"succeeded"}\n{"state":"succeeded"}\nnot json\n')
            self.assertEqual(soak.notices(worker), {'running': 1, 'succeeded': 2, 'unparsed': 1})
            pg = pathlib.Path(d) / 'postgres.log'
            pg.write_text('2026-12-19 LOG:  checkpoint starting: time\n2026-12-19 ERROR:  duplicate key value\n2026-12-19 FATAL:  terminating connection\n')
            self.assertEqual(soak.postgres_log(pg), {'counts': {'ERROR': 1, 'FATAL': 1}, 'first': ['ERROR:  duplicate key value', 'FATAL:  terminating connection']})


if __name__ == '__main__':
    unittest.main()
