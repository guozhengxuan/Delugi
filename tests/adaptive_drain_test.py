"""Offline sweep envelope, barrier and exact reduced-evidence regressions."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import adaptive_drain as drain
import campaign_adapters
import cohort_metrics
import cohort_store
import delugi_origin
import sweep_results
import compact_campaign
import replica_evidence as evidence
from bench.config import parameters
from remote_native import native as native_placement
from run_raptr_sustained import make_config


class Loopback:
    """Exercise the remote wait and release scripts without SSH."""
    def python(self):
        return sys.executable

    def command(self, argv, **options):
        return subprocess.run(argv, check=True, **options)


class BarrierTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.paths = {i: Path(tmp.name)/str(i) for i in range(4)}
        for p in self.paths.values():
            p.mkdir()
        self.connections = {i:Loopback() for i in self.paths}

    def test_no_release_on_timeout_or_missing_vote(self):
        for i in range(3):
            (self.paths[i]/'drain.ready').touch()
        self.assertFalse(drain.poll(list(self.paths.values())))
        status = drain.remote(self.connections, self.paths, .06)
        self.assertEqual(status['ready'], [0,1,2])
        self.assertEqual(status['release_sent'], [])
        self.assertFalse(any((p/'drain.release').exists() for p in self.paths.values()))
        with self.assertRaises(ValueError):
            drain.remote(self.connections, {0:self.paths[0]}, 1)

    def test_all_origins_vote_before_any_release(self):
        for path in self.paths.values():
            (path/'drain.ready').touch()
        status = drain.remote(self.connections, self.paths, 1)
        self.assertEqual(status['release_sent'], list(range(4)))
        self.assertEqual(status['errors'], {})
        self.assertTrue(all((p/'drain.release').is_file() for p in self.paths.values()))
        with self.assertRaises(FileExistsError):
            drain.release(self.paths[0])

    def test_closed_observer_prevents_unilateral_early_stop(self):
        for i in range(1,4):
            (self.paths[i]/'drain.ready').touch()
        (self.paths[0]/'final.json').touch()
        self.assertFalse(drain.local(list(self.paths.values()), 1))
        self.assertEqual(drain.remote(self.connections, self.paths, 1)['release_sent'], [])


class CampaignTests(unittest.TestCase):
    def test_shared_high_rate_plan(self):
        example = json.loads((ROOT/'benchmark/parameters.adaptive-n50.example.json').read_bytes())
        c = parameters(example)
        self.assertEqual(set(c['protocols']) | {'mysticeti-c'}, drain.PROTOCOLS)
        self.assertEqual(c['duration'], dict(warmup_s=0,measure_s=10,drain_s=5))
        for p in c['protocols']:
            r = campaign_adapters.resolve(c, p, 50, 500_000)
            self.assertEqual(r['effective']['remote_evidence'], 'replica-local-v1')
            self.assertEqual(r['allocation']['counts'], [100_000]*50)
            self.assertEqual(compact_campaign.arrival_offset_us(r['allocation'], 49, 99_999), 9_999_998)
            self.assertFalse(drain.enabled(p, 'silent-first-leader', 5))
            self.assertFalse(drain.enabled(p, 'healthy', 15))
        with self.assertRaisesRegex(ValueError, 'per honest origin'):
            campaign_adapters.resolve(c, 'delugi', 4, 100_001)
        for p in ('simpleit-mempool', 'autobahn'):
            settings = native_placement.settings(dict(rate=500_000, duration=10, warmup=0, drain=5,
                useful_bytes=250, population_profile='compact-n10-n50-v1'), 50, p)
            self.assertEqual(settings['counts'], [100_000]*50)
        raptr = make_config(ROOT,nodes=50,rate=500_000, duration_ms=10_000, drain_ms=5000,
                            useful_bytes=250, addresses=[f'127.0.0.1:{8000+i}' for i in range(50)])
        self.assertEqual(raptr['finite_workload']['counts'],[100_000]*50)
        for rate in (500_001, True, 0):
            with self.assertRaises(ValueError):
                compact_campaign.validate(dict(c, total_honest_input_tps=[1,rate]))
        compact_campaign.validate(dict(c, protocols=['mysticeti-c'], protocol_options={'mysticeti-c':{}}))
        with self.assertRaises(ValueError):
            compact_campaign.validate(dict(c, protocols=['simpleit-dispersed'], protocol_options={'simpleit-dispersed':{}}))


class ReportTests(unittest.TestCase):
    def host(self, i, samples, *, drain_us=5_000_000, prefix=None):
        start = (i+1)*10**12
        ledger = dict(window_start_us=start, window_end_us=start+1000,
                      observed_us=start+1000+drain_us, batch_ready_available=False)
        rows = [dict(origin=i, sequence=j, request_id=str(j), scheduled_us=start,
                     admitted_us=None if x=='rejected' else start+1,
                     rejected_us=start+2 if x=='rejected' else None,
                     materialized_us=None if x in (None,'rejected') else start+1+x,
                     useful_bytes=250) for j,x in enumerate(samples)]
        return evidence.summarize('raptr','run',i,ledger,rows,
                                  ['A'] if prefix is None else prefix, binding='receipt',size=250,count=len(rows))

    def merge(self, reports):
        return evidence.merge(reports,'raptr','run',[r['scheduled'] for r in reports],1000,250)

    def test_censored_ranks_window_and_drain(self):
        h = [self.host(0,[1000, 0, 50, 'rejected', None]), self.host(1, [500,500],drain_us=75)]
        cohort = self.merge(h)
        self.assertEqual(cohort['admission_to_output'], cohort_metrics.quantiles([1000,0,50,500,500],[5_000_999]))
        self.assertEqual(cohort['scheduled_to_output'], cohort_metrics.quantiles([1001,1,51,501,501],[5_001_000]*2))
        self.assertEqual((cohort['scheduled'],cohort['admitted'],cohort['completed']), (7,6,5))
        self.assertEqual((cohort['unfinished'],cohort['admitted_unfinished']), (2,1))
        self.assertEqual(cohort['window']['completion_count'],4)
        self.assertEqual(cohort['window']['pending_at_end'],2)
        self.assertEqual(cohort['window']['stability']['samples'][-1]['pending_admitted'],2)
        self.assertEqual(cohort['window']['unique_completion_tps'],4000)

    def test_drains_and_report_size_reach_sweep_metrics(self):
        reports = [self.host(0, [25], drain_us=1000), self.host(1, [None])]
        result = {}
        result['cohort'] = evidence.finish(result, reports, 'raptr', 'run', [1,1], 1000, 250)
        row = sweep_results.metrics(result, dict(protocol='raptr', nodes=2, duration_s=.001))
        self.assertEqual(row['drain_limit_origins'], 1)
        self.assertEqual(row['drain_max_ms'], 5000)
        self.assertEqual(row['drain_mean_ms'], 2500.5)
        self.assertEqual(row['replica_evidence_bytes'], len(json.dumps(reports, separators=(',',':')).encode()))
        self.assertEqual(row['admitted_unfinished'], 1)

    def test_local_quiescence_after_limit_censors_only_late_credit(self):
        with tempfile.TemporaryDirectory() as td:
            stop = 5_001_000
            ledger = dict(window_start_us=0, window_end_us=1000, observed_us=stop+100,
                          output_index_base=0, batch_ready_available=False)
            db = cohort_store.CohortDatabase(Path(td)/'cohort.sqlite', {0:ledger})
            try:
                streams = dict(requests=[],outputs=[],batches=[])
                for j in range(2):
                    common = dict(origin=0, request_id=str(j), sequence=j, useful_bytes=250, materialized_us=stop+j)
                    streams['requests'].append(dict(common, scheduled_us=0, admitted_us=10, batch_ready_us=None))
                    streams['outputs'].append(dict(common, output_index=j))
                db.ingest(lambda i, name: streams[name])
                self.assertEqual(delugi_origin.cap_local_drain(db), {0:1})
                summary = db.summarize()
                self.assertEqual(summary['admission_to_output'], cohort_metrics.quantiles([stop-10], [stop-10]))
                self.assertEqual(summary['completed'], 1)
                self.assertEqual(ledger['observed_us'], stop+100)
                self.assertEqual(db.scalar('SELECT count(*) FROM outputs'), 2)
            finally:
                db.close()

    def test_exact_pooled_percentiles_and_empty_origin(self):
        result = self.merge([self.host(0,[1]*100),self.host(1,[500]),self.host(2,[])])
        self.assertEqual(result['admission_to_output'], cohort_metrics.quantiles([1]*100+[500], []))
        self.assertEqual(self.merge([self.host(0,[])])['admission_to_output']['p50']['status'], 'empty')

    def test_reject_wrong_origin_missing_or_tampered_reports_and_fork(self):
        reports = [self.host(0,[100],prefix=['A','B']),self.host(1,[250])]
        self.merge(reports)
        with self.assertRaises(ValueError):
            self.merge(list(reversed(reports)))
        with self.assertRaises(ValueError):
            self.merge([reports[0], self.host(1,[250],prefix=['X'])])
        for field, value in [('run','other'),('observed',''),('drain_us',5_000_001),('binding','')]:
            invalid = copy.deepcopy(reports)
            invalid[1][field] = value
            with self.assertRaises(ValueError):
                self.merge(invalid)
        with self.assertRaises(ValueError):
            evidence.merge(reports[:1],'raptr','run',[1,1],1000,250)
        with self.assertRaises(ValueError):
            self.host(0, [None], drain_us=500)
        with self.assertRaises(ValueError):
            list(evidence.unpack(evidence.pack([1,2]), 1, 100))
        with self.assertRaises(ValueError):
            list(evidence.unpack(evidence.pack([1,2]), 2, 1))


if __name__ == '__main__':
    unittest.main()
