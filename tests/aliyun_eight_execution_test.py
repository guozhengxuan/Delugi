"""Exercise the ordered 31-host workload with synthetic controls and no cloud or SSH."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'benchmark')]
from baselines import autobahn_threshold as auth
from bench.logs import LogParser, ParseError
import campaign_execute as engine
import common_sustained_remote as sustained
import failure_logs
import replica_evidence
import run_sweep
import spec_provenance
import sweep_results
import tcp_window


EXPECTED = [('commit-moonshot', 50_000, False), ('commit-moonshot', 50_000, True),
            ('raptr', 10_000, None), ('raptr', 20_000, None), ('raptr', 50_000, None),
            ('delugi', 100_000, None), ('simpleit-mempool', 100_000, None),
            ('autobahn', 100_000, None)]


def synthetic_result(protocol, rate):
    """Only exercise the controller and replay checks. No native consensus runs here."""
    count = rate * 30
    result = dict(status='completed', cohort=dict(scheduled=count, admitted=count, completed=count,
                  window=dict(unique_completion_tps=rate, completion_count=count)))
    if protocol == 'commit-moonshot':
        result['controls'] = dict(max_block_bytes=1_048_576)
    elif protocol == 'delugi':
        result.update(spec_provenance.compact_vote_profile(True, 'recovery'))
        result['descriptor_repair'] = {str(i): dict(requests=0, replies=0, accepted=0, pending=0)
                                       for i in range(31)}
    elif protocol == 'autobahn':
        key = 'a' * 64
        phases = {p: dict.fromkeys(auth.OPS, int(p != 'fast')) for p in auth.PHASES}
        counters = {str(i): dict(public_sha256=key, signer=str(i), phases=phases) for i in range(31)}
        result.update(signature_mode=auth.COMPACT_MODE, use_fast_path=False,
                      qc_signer_identities_available=False, native_qc_binds_lane_tip_map=True,
                      threshold_public_sha256=key, threshold_metrics=auth.summarize(counters, [], key),
                      slot_counts=[dict(complete_slots=1, fast_slots=0, slow_slots=1)] * 31)
    return result


class EightTrials(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.output = Path(folder) / 'run'
        params = json.loads((ROOT / 'benchmark/parameters.monitored-n31-eight.example.json').read_bytes())
        raw = (ROOT / params['specification']['manifest']).read_bytes()
        self.enterContext(patch.object(spec_provenance, 'validate_spec',
                                       return_value=(None, raw, json.loads(raw), None, [])))
        self.plan = run_sweep.plan_for(params)
        self.enterContext(patch('campaign_plot.render', return_value={}))
        self.enterContext(patch.object(engine, '_run_published', side_effect=self.run_replica_group))
        self.calls, self.events = [], []
        self.idle_decay = [1] * 31
        self.fail_second = False
        self.failure = {}
        self.lease_expires_after = None
        owner = self

        class Session:
            """Simulate each host's sysctl while keeping the live observer checks."""
            def __init__(self, host, policy):
                self.host = host
                self.value = int(not policy['retain_after_idle'])

            def start(self):
                self.original = owner.idle_decay[self.host]
                owner.idle_decay[self.host] = self.value

            def close(self):
                owner.idle_decay[self.host] = self.original
                totals = dict(samples=1, nonempty_samples=1, connection_samples=1, cwnd_segments_sum=10,
                              rtt_us_sum=1000, queued_connection_samples=0, queued_cwnd_segments_sum=0)
                peers = {str(i): dict(totals) for i in range(30)}
                summary = dict(totals, per_peer=peers, tx_queue_bytes_peak=0, retrans_out_segments_peak=0,
                               connection_samples=30, cwnd_segments_sum=300, rtt_us_sum=30_000)
                return dict(original=self.original, effective=self.value, restored=self.original,
                            start_us=1, end_us=101, summary=summary,
                            trace=[[11, 30, 30, 10, 10, 300, 0, 30_000, 0, 0, 0]])

        self.enterContext(patch.object(tcp_window, 'commands',
                                       lambda hosts, policy, code: [(i, policy) for i in hosts]))
        self.enterContext(patch.object(tcp_window, 'Session', Session))

    def run_replica_group(self, resolved, *args, **kwargs):
        effective = resolved['effective']
        self.assertEqual(resolved['requested'].get('tcp_window'), effective.get('tcp_window'))
        retained = effective.get('tcp_window', {}).get('retain_after_idle')
        self.assertEqual(self.idle_decay, [int(not retained)] * 31)
        protocol, rate = resolved['protocol'], effective['total_honest_input_tps']
        self.calls.append((protocol, rate, retained))
        if self.fail_second and len(self.calls) == 2:
            raise RuntimeError('simulated second trial failure')
        if len(self.calls) in self.failure:
            return self.failure[len(self.calls)]
        return synthetic_result(protocol, rate)

    def execute(self):
        owner = self

        class Backend:
            def acquire(self, n):
                owner.events.append(('acquire', n))

            def publish(self, n, protocol):
                owner.events.append(('publish', n, protocol))

            def remaining(self, n):
                return 0 if len(owner.calls) == owner.lease_expires_after else 3600

            def run(self, resolved, path):
                return engine.run_published(resolved, dict(hosts=list(range(31))), path, {}, persist_result=False)

            def release(self, n):
                owner.events.append(('release', n, len(owner.calls), sum(owner.idle_decay)))
                return {'closed': True}

        return engine.execute(self.plan, {}, self.output, backend_factory=lambda *_: Backend(),
                              validate=lambda *_: getattr(owner, 'bindings', {}), minimum_remaining_s=600)

    def test_one_fleet_eight_distinct_cells_replay_without_relaunch(self):
        state = self.execute()
        self.assertEqual(state['status'], 'completed', state.get('error'))
        self.assertEqual(self.calls, EXPECTED)
        events = [('acquire', 31)] + [('publish', 31, p) for p in self.plan['config']['protocols']]
        events.append(('release', 31, 8, 31))
        self.assertEqual(self.events, events)
        self.assertTrue(state['fleets']['31']['closed'])
        logs = LogParser(self.output)
        self.assertEqual([r['trial_id'] for r in logs.rows], [t['id'] for t in self.plan['trials']])
        self.assertEqual([(r['protocol'], r['rate'], r.get('tcp_retain_after_idle'))
                          for r in logs.rows], EXPECTED)
        self.assertEqual([(r['tcp_sample_ms'], r['tcp_sampled_hosts'], r['tcp_socket_samples'])
                          for r in logs.rows[:2]], [(100, 31, 930)] * 2)
        groups = sweep_results.grouped(logs.rows)
        self.assertEqual(len(groups), 8)
        self.assertTrue(all(group['measured_trials'] == 1 for group in groups))
        self.assertEqual({sweep_results.tcp_label(g) for g in groups if g['protocol'] == 'commit-moonshot'},
                         {'TCP decay', 'TCP retain'})
        self.assertEqual(self.execute()['status'], 'completed')
        self.assertEqual(self.events, events)
        self.assertEqual(self.calls, EXPECTED)

    @staticmethod
    def replica_exit():
        return dict(status='failed', error='nonzero replica exit', process_failures={20: 1},
                    trial_cleanup=dict(hosts=list(range(31)), processes_stopped=True, network_restored=True))

    def raptr_shortfall(self):
        # A tiny verified population exercises the real reduction and progress
        # gates. The executor sees the same 31-host failed result shape.
        nonce = 'a'*32
        stopped = {i:dict(nonce=nonce, status='completed', exit_code=0, aborted=False,
                          owned_group_cleanup=dict(group_empty=True), cleanup_confirmed=True) for i in range(31)}
        result = dict(status='failed', nonce=nonce, adaptive_drain=dict(errors={}), correct_replicas=list(range(31)),
                      authentication={}, completion=stopped, cleanup=stopped,
                      network=dict(backend='observed-provider-wan-v1', synthetic_network_changes=False,
                                   cleanup=dict(synthetic_network_changes=False)))
        reports = []
        for i in range(31):
            receipt = f'{i:064x}'
            result['authentication'][i] = dict(verified=True, signer=i, receipt_sha256=receipt,
                                              sections=0, planned=1, admitted=1, origin_completed=0)
            ledger = dict(window_start_us=0, window_end_us=30_000_000, observed_us=35_000_000)
            rows = [dict(sequence=0, request_id=receipt, useful_bytes=25, origin=i,
                         scheduled_us=1, admitted_us=2)]
            reports.append(replica_evidence.summarize('raptr', nonce*2, i, ledger, rows, [],
                                                       binding=receipt, size=25, count=1))
        replica_evidence.finish(result, reports, 'raptr', nonce*2, [1]*31, 30_000_000, 25)
        with self.assertRaisesRegex(ValueError, 'round four') as error:
            sustained._require_raptr_progress(result, range(31), [dict(highest_round=0)]*31)
        result['error'] = str(error.exception)
        failure_logs.confirm_cleanup(result, stopped, result['network'])
        return result

    def test_verified_raptr_shortfall_stays_failed_and_does_not_block_next_protocol(self):
        self.failure = {5: self.raptr_shortfall()}
        state = self.execute()
        self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
        self.assertEqual(self.calls, EXPECTED)
        self.assertEqual(state['rows'][4]['status'], 'failed')
        self.assertIsNone(state['rows'][4]['metrics'])
        self.assertEqual(self.execute()['status'], 'completed_with_failures')
        self.assertEqual(self.calls, EXPECTED)
        # Even a recomputed file binding cannot substitute an unverified receipt.
        path = self.output / 'trials' / state['rows'][4]['trial_id'] / 'result.json'
        saved = json.loads(path.read_bytes())
        saved['authentication']['21']['verified'] = False
        engine.aliyun_bench.save(path, saved)
        state['rows'][4]['result'] = engine.file_binding(path)
        engine.aliyun_bench.save(self.output / 'state.json', state)
        with self.assertRaisesRegex(ValueError, 'confirmed isolation'):
            self.execute()
        self.assertEqual(self.calls, EXPECTED)

    def test_only_verified_healthy_raptr_shortfalls_with_complete_cleanup_are_isolated(self):
        result = self.raptr_shortfall()
        check = engine.isolated_replica_failure
        for protocol, case in [('autobahn', 'healthy'), ('delugi', 'healthy'), ('raptr', 'silent-first-leader')]:
            self.assertFalse(check(result, 31, protocol=protocol, case=case))
        for invalid in (dict(verification_failures=[0]), dict(supervisor_errors=[21]), dict(network={}),
                        dict(raptr_progress={}), dict(adaptive_drain=dict(errors={2:'timeout'})),
                        dict(authentication={}), dict(completion={}), dict(cleanup={}), dict(process_failures={2:1}),
                        dict(replica_evidence=result['replica_evidence'][:-1]), dict(trial_cleanup=None)):
            self.assertFalse(check(result | invalid, 31, protocol='raptr', case='healthy'))
        result['replica_evidence'][21]['admitted'] = 0
        self.assertFalse(check(result, 31, protocol='raptr', case='healthy'))
        report = result['replica_evidence'][21]
        report['sha256'] = replica_evidence.fingerprint({k:v for k,v in report.items() if k != 'sha256'})
        self.assertFalse(check(result, 31, protocol='raptr', case='healthy'))

    def test_native_exits_retain_failures_and_finish_remaining_cells_in_one_lease(self):
        self.failure = {2: self.replica_exit(), 5: self.replica_exit()}
        state = self.execute()
        self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
        self.assertEqual(self.calls, EXPECTED)
        self.assertEqual([e for e in self.events if e[0] != 'publish'],
                         [('acquire', 31), ('release', 31, 8, 31)])
        self.assertEqual([r['status'] for r in LogParser(self.output).rows],
                         ['failed' if i in self.failure else 'completed' for i in range(1, 9)])
        for i in self.failure:
            self.assertIsNone(state['rows'][i-1]['metrics'])
        self.assertEqual(self.execute()['status'], 'completed_with_failures')
        self.assertEqual(self.calls, EXPECTED)
        path = self.output / 'trials' / state['rows'][4]['trial_id'] / 'result.json'
        saved = json.loads(path.read_bytes())
        del saved['trial_cleanup']
        engine.aliyun_bench.save(path, saved)
        state['rows'][4]['result'] = engine.file_binding(path)
        engine.aliyun_bench.save(self.output / 'state.json', state)
        with self.assertRaisesRegex(ValueError, 'confirmed isolation'):
            self.execute()

    def test_missing_host_receipt_stops_before_next_cell(self):
        self.failure = {5: self.replica_exit()}
        self.failure[5]['trial_cleanup']['hosts'].pop()
        state = self.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.calls, EXPECTED[:5])
        self.assertEqual(self.events[-1], ('release', 31, 5, 31))
        self.assertEqual([r['status'] for r in state['rows'][5:]], ['not_run'] * 3)

    def test_lease_guard_is_rechecked_after_a_clean_replica_exit(self):
        self.failure = {5: self.replica_exit()}
        self.lease_expires_after = 5
        state = self.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.calls, EXPECTED[:5])
        self.assertEqual(self.events[-1], ('release', 31, 5, 31))
        self.assertEqual([r['status'] for r in state['rows'][4:]], ['failed'] + ['not_run'] * 3)

    def test_replica_exit_does_not_override_control_or_evidence_errors(self):
        for update in (dict(process_failures={}), dict(process_failures={20: 0}),
                       dict(process_failures={31: 1}), dict(process_failures={20: True}),
                       dict(supervisor_failures={19: 124, 20: 1}), dict(supervisor_errors=[3]),
                       dict(cleanup_errors={1: 'missing'}), dict(verification_failures=[{'replica': 1}]),
                       dict(network_cleanup_error='unsafe'), dict(trial_cleanup=None)):
            self.assertFalse(engine.isolated_replica_failure({**self.replica_exit(), **update}, 31))

    def test_failure_restores_retention_and_stops_without_repeating(self):
        self.fail_second = True
        state = self.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertIn('simulated second trial failure', state['error'])
        self.assertEqual(self.events[-1], ('release', 31, 2, 31))
        self.assertEqual([r['status'] for r in LogParser(self.output).rows],
                         ['completed', 'failed'] + ['not_run'] * 6)
        # An ambiguous exception permits a second cleanup attempt only.
        self.assertEqual(sum(e[0] == 'release' for e in self.events), 1)
        with self.assertRaisesRegex(RuntimeError, 'no implicit rerun'):
            self.execute()
        self.assertEqual(self.calls, EXPECTED[:2])
        self.assertEqual(sum(e[0] == 'acquire' for e in self.events), 1)
        self.assertEqual(sum(e[0] == 'release' for e in self.events), 2)

    def test_resume_and_analysis_reject_crossed_treatments_or_reordered_rows(self):
        state = self.execute()
        self.assertEqual(state['status'], 'completed', state.get('error'))
        rows = state['rows']
        for replacement in ([rows[1], rows[0]], [dict(rows[0], tcp_window=rows[1]['tcp_window']), rows[1]]):
            (self.output / 'state.json').write_text(json.dumps(dict(state, rows=replacement + rows[2:])))
            with self.assertRaises(ParseError):
                LogParser(self.output)
            with self.assertRaises(ValueError):
                self.execute()
        self.assertEqual(self.calls, EXPECTED)

    def test_replay_rejects_resolved_tcp_mismatch(self):
        state = self.execute()
        first = state['rows'][0]['trial_id']
        path = self.output / 'resolved' / f'{first}.json'
        record = json.loads(path.read_bytes())
        record['effective']['tcp_window']['retain_after_idle'] = True
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(ParseError, 'resolved TCP'):
            LogParser(self.output)
        with self.assertRaisesRegex(ValueError, 'resolved TCP'):
            self.execute()

    def test_crossed_socket_evidence_is_rejected_even_with_a_fresh_file_hash(self):
        state = self.execute()
        first, second = state['rows'][:2]
        path = Path(first['result']['path'])
        path.write_bytes(Path(second['result']['path']).read_bytes())
        first['result'] = engine.file_binding(path)
        (self.output / 'state.json').write_text(json.dumps(state))
        with self.assertRaisesRegex(ParseError, 'TCP window evidence'):
            LogParser(self.output)
        with self.assertRaisesRegex(ValueError, 'TCP window evidence'):
            self.execute()
        self.assertEqual(self.calls, EXPECTED)
