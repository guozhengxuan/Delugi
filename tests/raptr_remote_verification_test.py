"""Offline checks for failure diagnostics during Raptr host verification."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import common_sustained_remote as remote


class RaptrVerification(unittest.TestCase):
    def test_failed_host_cancels_stuck_peers_without_repolling(self):
        hosts = [dict(replica=i) for i in range(31)]
        arrived = Barrier(len(hosts), timeout=5)
        visits = []

        def check(host):
            visits.append(host['replica'])
            arrived.wait()
            if host['replica'] == 21:
                raise RuntimeError('native replica exited')
            return None  # The rest would have kept waiting for the full deadline.

        with self.assertRaisesRegex(RuntimeError, '21: .*native replica exited'):
            remote._poll_raptr(hosts, check, 'readiness', timeout=5, interval=.2)
        self.assertEqual(sorted(visits), list(range(31)))

    def test_polling_keeps_a_deadline_and_requires_every_response(self):
        hosts = [dict(replica=i) for i in range(4)]
        visits = []

        def check(host):
            i = host['replica']
            visits.append(i)
            return None if i == 2 and visits.count(i) == 1 else i

        replies = remote._poll_raptr(hosts, check, 'completion', timeout=1, interval=.001)
        self.assertEqual(replies, {i:i for i in range(4)})
        self.assertEqual(sorted(visits), [0, 1, 2, 2, 3])
        with self.assertRaisesRegex(RuntimeError, 'completion deadline'):
            remote._poll_raptr(hosts, lambda _: None, 'completion', timeout=.01, interval=1)

    def test_failure_report_survives_cleanup_and_never_copies_remote_output(self):
        resolved = {'nodes': 4, 'case': 'healthy', 'effective': {
            'total_honest_input_tps': 50000, 'duration': {'measure_s': 30, 'drain_s': 5},
            'useful_transaction_bytes': 25, 'timing': {'Delta_ms': 2000},
            'network': {'added_one_way_delay_ms': 0, 'validator_egress_mbps': 1000}}}
        hosts = [{'replica': i, 'advertised': f'10.1.1.{i+1}:8000', 'budget': {},
                  'artifact': {'binary_sha256': 'a'*64, 'directory': '/test'}} for i in range(4)]
        markers = {0: 'RAPTR_VERIFY_NATIVE:EXIT=-9', 2: 'RAPTR_VERIFY_TRACE', 3: 'RAPTR_VERIFY_SUMMARY'}
        attempts = []

        class Connection:
            def __init__(self, host):
                self.i = host['replica']

            def python(self):
                return '/test/python'

            def command(self, *args, **kwargs):
                pass

            def preflight(self):
                return {}

            def rpc(self, request):
                action = request['action']
                if action == 'keygen':
                    return {'files_hex': {'committee.json': '7b7d', 'genesis-ledger.bcs': '00',
                                          **{f'key-{i}.json': '01' for i in range(4)}}}
                if action == 'status':
                    return {'resource-summary': {'status': 'completed', 'cleanup_confirmed': True}}
                if action == 'verify':
                    attempts.append((self.i, request.get('local_summary')))
                    if self.i in markers:
                        text = 'sensitive-err' * 2000 + '\nRuntimeError: ' + markers[self.i] + '\n'
                        raise subprocess.CalledProcessError(1, ['sensitive-command'],
                                                            output='sensitive-out', stderr=text)
                    return {'verified': True, 'local_summary': 'sensitive-summary'}
                if action == 'abort':
                    return {'cleanup_confirmed': True}
                return {}

        with tempfile.TemporaryDirectory() as tmp, patch.object(remote, 'NativeNetwork') as network, \
                patch.object(remote.adaptive_drain, 'remote', return_value={}):
            network.return_value.network_evidence = {}
            out = Path(tmp)/'trial'
            result = remote.run_raptr(resolved, {'hosts': hosts}, out, Connection)
            saved = (out/'result.json').read_text()
        self.assertEqual(sorted(attempts), [(i, True) for i in range(4)])
        self.assertEqual(result['status'], 'failed')
        self.assertNotIn('authentication', result)
        self.assertNotIn('reduction', result)
        self.assertNotIn('sensitive', saved)
        self.assertEqual(sorted(result['cleanup']), list(range(4)))
        network.return_value.clear_network.assert_called_once()
        failures = json.loads(saved)['verification_failures']
        self.assertEqual([(f['replica'], f['stage'], f['rpc_exit']) for f in failures],
                         [(0, 'native_receipt', 1), (2, 'latency_trace', 1), (3, 'local_summary', 1)])
        self.assertEqual(failures[0]['native_exit'], -9)
        self.assertNotIn('native_exit', failures[1])

    def test_worker_and_transport_failures_have_bounded_safe_reasons(self):
        def failed(stderr, code=1):
            return subprocess.CalledProcessError(code, ['sensitive-command'], stderr=stderr)
        cases = [
            (failed(b'File "/test/raptr_trace.py", line 48\nMemoryError\n'), 'latency_trace', 'memory_error'),
            (failed('File "/test/replica_evidence.py"\nOSError: [Errno 28] sensitive'),
             'local_summary', 'storage_full'),
            (failed('ValueError: native signed-receipt verifier failed'),
             'native_receipt', 'native signed-receipt verifier failed'),
            (failed('subprocess.TimeoutExpired: --verify-workload-ledger sensitive'), 'native_receipt', 'timeout'),
            (failed('ValueError: invalid rejection time\n\nThe above exception was the direct cause '
                    'of the following exception:\n\nRuntimeError: RAPTR_VERIFY_SUMMARY'),
             'local_summary', 'invalid rejection time'),
            (failed(b'\xff', 137), 'verify_rpc', 'killed'),
            (failed('ValueError: RAPTR_VERIFY_TRACE sensitive'), 'verify_rpc', 'unclassified'),
            (failed('ValueError: sensitive' * 10000), 'verify_rpc', 'unclassified'),
            (subprocess.TimeoutExpired('sensitive', 330), 'verify_rpc', 'timeout'),
            (ValueError('RPC reply exceeds bound'), 'verify_rpc', 'RPC reply exceeds bound'),
            (RuntimeError('sensitive'), 'verify_rpc', 'unclassified'),
        ]
        for error, stage, reason in cases:
            with self.subTest(stage=stage, reason=reason):
                report = remote._raptr_verification_failure(2, error)
                self.assertEqual((report['stage'], report['reason']), (stage, reason))
                self.assertNotIn('native_exit', report)
                self.assertNotIn('sensitive', json.dumps(report))
                self.assertLess(len(json.dumps(report)), 180)


if __name__ == '__main__':
    unittest.main()
