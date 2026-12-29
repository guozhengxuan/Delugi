"""Exercise the real sweep lifecycle with local files and simulated replicas."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aliyun_eight_execution_test as fixture
from bench.logs import LogParser
import campaign_execute
import experiment_retention as retention
import trial_storage
from trial_failure_continuation_test import mark


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def create(root, name, data=b'data'):
    path = root / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class TrialFiles(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.base / 'trial'
        self.report = create(self.root, 'result.json', b'{"status":"completed"}')

    def finish(self):
        return retention.finish(self.root, report=self.report, sha256=sha(self.report))

    def test_generated_data_is_scoped_to_the_owned_trial(self):
        remove = ['private-keys/bls-1.json', 'keys/threshold-0.json',
                  'trial/receipts/replica-1-completed-0.bits', 'trial/causal-traces/replica-0.json',
                  'replicas/node-1/requests.jsonl', 'replicas/node-1/db/quorumstoreDB/000004.log',
                  'replicas/node-1/latency-trace.json', 'host-0/fixture/store/000007.sst',
                  'host-0/observer/worker-0/batch-' + 'a'*64 + '.bin', 'host-0/ledger.json',
                  'trial/store-2-primary/CURRENT', 'trial/observer-3/proofs/slot-55.bin',
                  'trial/cohorts/replica-0/outputs-00000001.json', 'trial/cohort-reduction.sqlite',
                  'trial/record-storage/replica-0/wal', '0/fixture/genesis/storage-0/LOG',
                  '0/fixture/genesis/private-config-0.yaml', '0/ledger.json', 'runtime.tar',
                  'trial/ingress/1.jsonl', 'trial/evidence-1.stream.gz', 'host-1/logs/primary.log',
                  '0/validator.log', 'process-2.stdout', 'trial/application-2.log', 'trial/stages-3.jsonl']
        keep = ['config.json', 'trial/proxy.json', 'keys/threshold-public.json',
                'trial/manifest.json', 'artifact/unified-build.json', 'trial/traffic.jsonl',
                'trial/snapshots.json', 'failure-logs/replica-7.stderr', 'trial/summary.csv',
                'plots/chart.png', 'notes.md', 'ledger.json', 'trial/unknown.dat', 'store/config.toml',
                'store/summary.json', 'trial/store-2-primary/chart.pdf', 'manual/journals.tar.zst']
        for name in remove + keep:
            create(self.root, name)
        outside = create(self.base, 'other/output.jsonl')
        (self.root/'linked').symlink_to(outside.parent)
        (self.root/'output.jsonl').symlink_to(outside)
        os.link(outside, self.root/'planned.jsonl')
        receipt = self.finish()
        self.assertEqual(receipt['status'], 'completed')
        self.assertEqual(receipt['removed_files'], len(remove) + 1)
        self.assertEqual(receipt['logical_bytes'], 4*(len(remove) + 1))
        for name in remove:
            self.assertFalse((self.root/name).exists(), name)
        for name in keep:
            self.assertEqual((self.root/name).read_bytes(), b'data')
        self.assertEqual(outside.read_bytes(), b'data')
        self.assertTrue((self.root/'output.jsonl').is_symlink())
        self.assertEqual(json.loads((self.root/'retention.json').read_bytes()), receipt)
        later = create(self.root, 'requests.jsonl')
        self.assertEqual(self.finish()['status'], 'deferred')
        self.assertTrue(later.is_file())

    def test_event_stream_retains_aggregate_role_timing_only(self):
        trace = create(self.root, 'trial/replicas/node-0/latency-trace.json',
                       b'{"role_timing":{"votes":3},"event_count":1,"events":[\n{"at_us":1}\n]}\n')
        self.assertEqual(self.finish()['status'], 'completed')
        self.assertFalse(trace.exists())
        self.assertEqual(json.loads(trace.with_name('latency-summary.json').read_bytes()),
                         {'role_timing': {'votes': 3}, 'event_count': 1})

    def test_unverified_or_changed_report_keeps_the_journals(self):
        raw = create(self.root, 'output.jsonl')
        for bad in (b'{}', b'{"status":"failed"}', b'{"status":"running"}', b'{'):
            self.report.write_bytes(bad)
            self.assertEqual(self.finish()['status'], 'deferred')
        self.report.write_bytes(b'{"status":"completed"}')
        self.assertEqual(retention.finish(self.root, report=self.report, sha256='0'*64)['status'], 'deferred')
        link = self.base/'link'
        link.symlink_to(self.root)
        self.assertEqual(retention.finish(link, report=link/'result.json', sha256=sha(self.report))['status'], 'deferred')
        self.assertTrue(raw.is_file())
        self.assertFalse((self.root/'retention.json').exists())

    def test_check_multipart_tcp_and_proxy_before_cleanup(self):
        raw = create(self.root, 'trial/output.jsonl')
        proxy = create(self.root, 'trial/proxy.json', b'{}')
        result = dict(status='passed', tcp_window=dict(hosts=['x'*200]*10),
                      uniform_proxy=dict(report_sha256=sha(proxy)), cohort=dict(note='c'*2000))
        with patch.object(trial_storage, 'FILE_BYTES', 1024), patch.object(trial_storage, 'PART_BYTES', 512):
            trial_storage.write_result(self.report, result)
            digest = sha(self.report)
            for path in (proxy, self.root/'tcp-window.json', next(self.root.glob('trial-*.part'))):
                original = path.read_bytes()
                path.write_bytes(b'bad')
                self.assertEqual(self.finish()['status'], 'deferred')
                self.assertTrue(raw.is_file())
                path.write_bytes(original)
            self.assertEqual(self.finish()['status'], 'completed')
            self.assertFalse(raw.exists())
            self.assertEqual(campaign_execute.read_trial_result(self.report, digest), result)


class SweepLifecycle(unittest.TestCase):
    def setUp(self):
        self.suite = fixture.EightTrials()
        self.addCleanup(self.suite.doCleanups)
        self.suite.setUp()
        self.owned = []

    def run_group(self, resolved, published, output, *args, **kwargs):
        output.mkdir(parents=True)
        if self.owned:
            self.assertFalse((self.owned[-1]/'trial/control.jsonl').exists())
        self.owned.append(output)
        create(output, 'trial/control.jsonl')
        create(output, 'failure-logs/replica-7.stderr')
        return self.suite.run_replica_group(resolved, published, output, *args, **kwargs)

    def test_confirmed_failure_and_success_clean_before_next_trial_and_replay(self):
        self.suite.failure = {1: mark('commit-moonshot')}
        with patch.object(campaign_execute, '_run_published', side_effect=self.run_group):
            state = self.suite.execute()
            self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
            self.assertEqual(len(self.owned), 8)
            for row, root in zip(state['rows'], self.owned):
                self.assertEqual(row['retention']['status'], 'completed')
                self.assertTrue((root/'failure-logs/replica-7.stderr').is_file())
                self.assertFalse((root/'trial/control.jsonl').exists())
            self.assertEqual(len(LogParser(self.suite.output).rows), 8)
            self.assertEqual(self.suite.execute()['status'], state['status'])
            self.assertEqual(len(self.owned), 8)

    def test_all_six_verified_profiles_can_be_reparsed_after_cleanup(self):
        params = json.loads((fixture.ROOT / 'benchmark/parameters.monitored-n31-eight.example.json').read_bytes())
        protocols = [*params['bench']['protocols'], 'mysticeti-c']
        params['node']['protocol_options']['mysticeti-c'] = dict(startup_seconds=10)
        params['bench'].update(protocols=protocols, rate=[75_000],
                               schedule=[dict(protocol=p, rate=75_000) for p in protocols])
        self.suite.plan = fixture.run_sweep.plan_for(params)
        with patch.object(campaign_execute, '_run_published', side_effect=self.run_group):
            state = self.suite.execute()
        self.assertEqual(state['status'], 'completed', state.get('error'))
        self.assertEqual(len(self.owned), 6)
        self.assertTrue(all(row['retention']['removed_files'] == 1 for row in state['rows']))
        reports = LogParser(self.suite.output).export()
        rows = json.loads(Path(reports['summary']).read_bytes())['rows']
        self.assertEqual({r['protocol'] for r in rows}, set(protocols))
        self.assertTrue(all(r['goodput_tps'] == 75_000 for r in rows))

    def test_ambiguous_dispatch_keeps_evidence_and_releases_fleet(self):
        self.suite.fail_second = True
        with patch.object(campaign_execute, '_run_published', side_effect=self.run_group):
            state = self.suite.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.suite.events[-1][0], 'release')
        self.assertTrue((self.owned[-1]/'trial/control.jsonl').is_file())
        self.assertFalse((self.owned[-1]/'retention.json').exists())

    def test_preexisting_trial_is_never_reused_or_pruned(self):
        trial_id = self.suite.plan['trials'][0]['id']
        existing = create(self.suite.output / 'trials' / trial_id, 'trial/control.jsonl')
        state = self.suite.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertIn('fresh owned directory', state['error'])
        self.assertEqual(self.suite.calls, [])
        self.assertEqual(existing.read_bytes(), b'data')
        self.assertEqual(self.suite.events[-1][0], 'release')

    def test_cleanup_failure_does_not_repeat_a_trial_or_stop_teardown(self):
        with patch.object(retention, '_retire', side_effect=PermissionError('read-only')):
            state = self.suite.execute()
        self.assertEqual(state['status'], 'completed', state.get('error'))
        self.assertEqual(self.suite.calls, fixture.EXPECTED)
        self.assertTrue(all(row['retention']['status'] == 'partial' for row in state['rows']))
        self.assertEqual(self.suite.events[-1][0], 'release')


if __name__ == '__main__':
    unittest.main()
