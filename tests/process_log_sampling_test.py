"""Exercise remote export and controller ingestion in memory without SSH."""
import gzip
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import aliyun_bench
import common_cloud_worker as worker
import remote_native as native
import runtime_evidence as evidence


class Sampling(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'host'
        self.root.mkdir()
        self.owner = {'nonce': 'a'*32, 'plan_sha256': 'b'*64}
        self.put('owner.json', self.owner)
        self.put('result.json', {'replica': 2, 'status': 'completed'})

    def put(self, name, data):
        path = self.root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())

    def test_deterministic_selection_and_limits(self):
        self.assertIsNone(evidence.log_sample('x', 4, 'healthy', None))
        for case in ['missing-data', 'silent-first-leader']:
            self.assertIsNone(evidence.log_sample('x', 4, case, 0))
        for k in (0, 1, 4, 50):
            a = evidence.log_sample('trial-1', 50, 'healthy', k)
            self.assertEqual(a, evidence.log_sample('trial-1', 50, 'healthy', k))
            self.assertEqual(len(set(a['selected_replicas'])), k)
        for bad in (True, -1, 5, 1.5):
            with self.assertRaises(ValueError):
                evidence.log_sample('x', 4, 'healthy', bad)
        with self.assertRaises(ValueError):
            evidence.log_options('true')

    def native_export(self, protocol='simpleit-mempool', omit=True, **settings):
        cfg = dict(population_profile='compact-n10-n50-v1', case='healthy', faulty=[],
                   omit_replica=None, pause_replica=None)
        request = dict(self.owner, host={'replica': 2}, settings=cfg | settings,
                       protocol=protocol, compression='gzip', **evidence.log_options(omit))
        stream = io.BytesIO()
        with patch.object(native, 'root_for', return_value=self.root):
            native.export_evidence(request, stream)
        return stream.getvalue()

    def test_only_exact_process_logs_are_skipped_before_transfer(self):
        logs = ['logs/'+name+'.log' for name in ['primary', 'worker-0', 'application', 'validator']]
        for name in logs:
            self.put(name, b'diagnostic output\n' * 4096)
        required = ['result.json', 'host-events.jsonl', 'observer/proofs/slot-1.bin',
                    'logs/other.log', 'logs/verification.json', 'ledger.json', 'crypto-0.json',
                    'observer/threshold-metrics.json', 'cohorts/index.json', 'omissions-2.json']
        simpleit = ['fixture/observer-2/output.jsonl', 'fixture/observer-2/requests.jsonl',
                    'fixture/observer-2/decisions.jsonl', 'fixture/threshold-2/threshold-metrics.json']
        for name in required[1:] + simpleit + ['fixture/private-keys/secret.key']:
            self.put(name, name.encode())
        for protocol in ('simpleit-mempool', 'simpleit-dispersed', 'autobahn', 'autobahn-blips', 'mysticeti'):
            with self.subTest(protocol=protocol):
                full = self.native_export(protocol, False)
                sample = self.native_export(protocol)
                self.assertLess(len(sample), len(full))
                for omit, data in [(True, sample), (False, full)]:
                    target = self.base / (protocol + str(omit))
                    target.mkdir()
                    metadata = dict(self.owner, replica=2, **evidence.log_options(omit))
                    evidence.unpack(io.BytesIO(gzip.decompress(data)), target, expected_metadata=metadata)
                    names = required + (simpleit if protocol.startswith('simpleit') else []) + ([] if omit else logs)
                    self.assertEqual({str(p.relative_to(target)) for p in target.rglob('*') if p.is_file()}, set(names))
                    for name in names:
                        self.assertEqual((target/name).read_bytes(), (self.root/name).read_bytes())
        for name in logs:
            self.assertTrue((self.root/name).exists())

    def test_faults_failures_and_linked_inputs_never_silently_sampled(self):
        for cfg in [dict(case='silent-first-leader'), dict(faulty=[0]), dict(omit_replica=0),
                    dict(pause_replica=1), dict(population_profile=None)]:
            with self.assertRaisesRegex(ValueError, 'completed healthy'):
                self.native_export(**cfg)
        self.put('result.json', {'replica': 2, 'status': 'failed'})
        with self.assertRaisesRegex(ValueError, 'completed healthy'):
            self.native_export()
        self.native_export(omit=False)
        self.put('result.json', {'replica': 2, 'status': 'completed'})
        (self.root/'logs').mkdir()
        (self.root/'logs/primary.log').symlink_to(self.root/'result.json')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.native_export()

    def test_raptr_controller_checks_the_requested_policy_and_keeps_signed_files(self):
        self.put('request.json', {'evaluation_profile': worker.COMPACT, 'protocol': 'raptr'})
        self.put('resource-summary.json', {'cleanup_confirmed': True, 'status': 'completed'})
        logs = ['node.stdout', 'node.stderr', 'supervisor.stdout', 'supervisor.stderr']
        keep = ['control.jsonl', 'process.json'] + ['replicas/node-2/'+name for name in
                ['output.jsonl', 'requests.jsonl', 'planned.jsonl', 'latency-trace.json',
                 'workload-manifest.json', 'effective-profile.json', 'final.json']]
        for name in logs + keep:
            self.put(name, name.encode() * 100)
        connection = aliyun_bench.Connection({'artifact': {'directory': '/test'}})
        ignore_request = False
        def command(argv, input, stdout, **kwargs):
            request = json.loads(input)
            if ignore_request:
                request.pop('omit_process_logs', None)
            with patch.object(worker.sys, 'stdout', SimpleNamespace(buffer=stdout)):
                worker.export(request)
        with patch.object(worker, 'root_for', return_value=self.root), patch.object(connection, 'command', command):
            def collect(name, omit=True, compact=True):
                return connection.collect(self.owner['nonce'], self.base/name, compact=compact, omit_process_logs=omit)
            with self.assertRaisesRegex(ValueError, 'pilot'):
                collect('pilot', compact=False)
            with self.assertRaisesRegex(ValueError, 'verified'):
                collect('premature')
            self.put('verification.json', {'verified': True})
            full = collect('full', omit=False)
            sample = collect('sample')
            self.assertLess(sample['archive_bytes'], full['archive_bytes'])
            self.assertEqual(sample['archive_bytes'], (self.base/'sample/evidence.stream.gz').stat().st_size)
            for name in logs:
                self.assertTrue((self.base/'full/files'/name).is_file())
                self.assertFalse((self.base/'sample/files'/name).exists())
            for name in keep + ['verification.json', 'resource-summary.json']:
                self.assertEqual((self.base/'sample/files'/name).read_bytes(), (self.root/name).read_bytes())
            ignore_request = True
            with self.assertRaisesRegex(ValueError, 'metadata'):
                collect('stale-worker')


if __name__ == '__main__':
    unittest.main()
