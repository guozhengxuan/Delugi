"""Exercise isolated failures offline, with the real controller and simulated host sessions."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aliyun_eight_execution_test as fixture
import failure_logs
from bench.logs import LogParser, ParseError
import campaign_execute as engine


def mark(protocol, phase='verification', result=None):
    network = dict(backend='observed-provider-wan-v1', synthetic_network_changes=False,
                   cleanup=dict(synthetic_network_changes=False))
    if result is None:
        result = dict(status='failed', protocol=protocol, error='trial failed',
                      verification_failures=[dict(replica=7)], cohort=dict(scheduled=-1))
    result.update(nonce='a' * 32, network=network)
    failure_logs.confirm_cleanup(result, range(31), network, protocol=protocol, phase=phase)
    return result


class TrialContinuation(unittest.TestCase):
    def setUp(self):
        self.f = fixture.EightTrials()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_all_six_marked_failures_are_retained_once_and_excluded_from_metrics(self):
        params = json.loads((fixture.ROOT / 'benchmark/parameters.monitored-n31-eight.example.json').read_bytes())
        protocols = params['bench']['protocols'] + ['mysticeti-c']
        params['node']['protocol_options']['mysticeti-c'] = dict(startup_seconds=10)
        schedule = [dict(protocol=p, rate=75_000) for p in protocols]
        params['bench'].update(protocols=protocols, rate=[75_000], schedule=schedule)
        self.f.plan = fixture.run_sweep.plan_for(params)
        self.f.failure = {i: mark(p, 'verification' if i % 2 else 'workload')
                          for i, p in enumerate(protocols, 1)}
        state = self.f.execute()
        self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
        self.assertEqual(self.f.calls, [(p, 75_000, None) for p in protocols])
        self.assertEqual(self.f.events[-1], ('release', 31, 6, 31))
        self.assertTrue(all(r['metrics'] is None for r in state['rows']))
        rows = LogParser(self.f.output).rows
        self.assertEqual([(r['protocol'], r['status']) for r in rows], [(p, 'failed') for p in protocols])
        self.assertTrue(all('goodput_tps' not in r for r in rows))
        self.assertEqual(self.f.execute()['status'], 'completed_with_failures')
        self.assertEqual(len(self.f.calls), 6)

    def test_large_failed_result_bound_on_disk_and_reread_during_replay(self):
        failed = mark('commit-moonshot')
        failed['diagnostics'] = 'x' * (16 * 1024**2)
        self.f.failure = {1: failed}
        state = self.f.execute()
        self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
        self.assertEqual(self.f.calls, fixture.EXPECTED)
        self.assertEqual(LogParser(self.f.output).rows[0]['status'], 'failed')
        self.assertEqual(self.f.execute()['status'], 'completed_with_failures')
        path = Path(state['rows'][0]['result']['path'])
        with self.assertRaisesRegex(ValueError, 'bounded configuration'):
            engine.read(path)
        with path.open('ab') as stream:
            stream.write(b' ')
        with self.assertRaisesRegex(ValueError, 'saved trial result changed'):
            self.f.execute()
        with self.assertRaisesRegex(ParseError, 'frozen trial result changed'):
            LogParser(self.f.output)
        self.assertEqual(self.f.calls, fixture.EXPECTED)

    def test_invalid_cohort_after_success_can_fail_one_cell_without_losing_evidence(self):
        first = mark('commit-moonshot', 'postprocess', fixture.synthetic_result('commit-moonshot', 50000))
        first['cohort']['completed'] += 1
        self.f.failure = {1: first}
        state = self.f.execute()
        self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
        row = state['rows'][0]
        self.assertIsNone(row['metrics'])
        saved = engine.read_trial_result(row['result']['path'], row['result']['sha256'])
        self.assertEqual(saved['failure_kind'], 'controller_postprocess')
        self.assertEqual(saved['cohort'], first['cohort'])
        self.assertEqual(self.f.calls, fixture.EXPECTED)
        self.assertEqual(LogParser(self.f.output).rows[0]['status'], 'failed')
        self.assertEqual(self.f.execute()['status'], 'completed_with_failures')

    def test_forged_cleanup_fails_even_if_outer_result_binding_is_recomputed(self):
        self.f.failure = {1: mark('commit-moonshot')}
        state = self.f.execute()
        row = state['rows'][0]
        path = Path(row['result']['path'])
        saved = json.loads(path.read_bytes())
        saved['network']['cleanup']['synthetic_network_changes'] = True
        path.write_text(json.dumps(saved))
        row['result']['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.f.output / 'state.json').write_text(json.dumps(state))
        with self.assertRaisesRegex(ValueError, 'confirmed isolation'):
            self.f.execute()
        with self.assertRaisesRegex(ParseError, 'confirmed isolation'):
            LogParser(self.f.output)

    def test_lease_expiration_after_verification_failure_prevents_next_trial(self):
        self.f.failure = {1: mark('commit-moonshot')}
        self.f.lease_expires_after = 1
        state = self.f.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.f.calls, fixture.EXPECTED[:1])
        self.assertEqual(self.f.events[-1], ('release', 31, 1, 31))

    def test_incomplete_cleanup_stops_even_with_a_phase_marker(self):
        failed = mark('commit-moonshot')
        failed['trial_cleanup']['hosts'].pop()
        self.f.failure = {1: failed}
        state = self.f.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.f.calls, fixture.EXPECTED[:1])
        self.assertEqual(self.f.events[-1], ('release', 31, 1, 31))

    def test_stage_identity_error_cannot_be_downgraded_by_postprocessing_proof(self):
        first = mark('commit-moonshot', 'postprocess', fixture.synthetic_result('commit-moonshot', 50000))
        first.update(origin_stages=[], stage_run_id='b' * 32)
        self.f.failure = {1: first}
        state = self.f.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertIn('nonce differ', state['error'])
        self.assertEqual(self.f.calls, fixture.EXPECTED[:1])

    def test_tcp_cleanup_error_stops_after_ordinary_failure(self):
        self.f.failure = {1: mark('commit-moonshot')}
        observe = fixture.tcp_window.observe

        def bad_restore(*args):
            result, report = observe(*args)
            return result, {}

        with patch.object(fixture.tcp_window, 'observe', bad_restore):
            state = self.f.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.f.calls, fixture.EXPECTED[:1])
        self.assertEqual(self.f.events[-1], ('release', 31, 1, 31))


class EvidenceBounds(unittest.TestCase):
    def test_rejects_unbounded_linked_empty_and_invalid_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'result.json'
            for raw in (b'', b'null', b'[]', b'{'):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    engine.read_trial_result(path, hashlib.sha256(raw).hexdigest())
            path.write_bytes(b'{}')
            link = path.with_suffix('.link')
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                engine.read_trial_result(link, hashlib.sha256(b'{}').hexdigest())
            with path.open('wb') as stream:
                stream.truncate(engine.MAX_TRIAL_RESULT_BYTES + 1)
            with self.assertRaisesRegex(ValueError, 'bounded regular trial'):
                engine.read_trial_result(path, '0' * 64)

    def test_supervisor_exit_requires_matching_terminal_receipts(self):
        for p in ('autobahn', 'simpleit-mempool', 'commit-moonshot', 'mysticeti-c'):
            for code in (124, 125, 1):
                cleanup = {i: dict(state='finished', exit_code=code if i == 3 else 0,
                                  key_removed=True) for i in range(31)}
                failed = dict(status='failed', protocol=p, cleanup=cleanup, supervisor_failures={3: code})
                def check():
                    mark(p, 'workload', failed)
                    return engine.isolated_replica_failure(failed, 31, protocol=p)
                self.assertTrue(check())
                self.assertTrue(engine.isolated_replica_failure(json.loads(json.dumps(failed)), 31, protocol=p))
                cleanup[3]['exit_code'] = 2
                self.assertFalse(check())
                cleanup[3]['exit_code'] = code
                if p == 'commit-moonshot':
                    cleanup[0]['key_removed'] = False
                    self.assertFalse(check())
                    cleanup[0]['key_removed'] = True
                cleanup[12]['state'] = 'owned_termination_requested'
                self.assertFalse(check())

    def test_marker_must_match_protocol_hosts_network_phase_and_nonce(self):
        for update in (dict(nonce='b' * 32), dict(cleanup_errors={9: 'missing'}),
                       dict(startup_failure=True), dict(process_failures={10: 0}),
                       dict(supervisor_failures={10: 1}), dict(supervisor_errors=[9]),
                       dict(trial_isolation=None), dict(protocol='raptr')):
            failed = mark('autobahn')
            failed.update(update)
            self.assertFalse(engine.isolated_replica_failure(failed, 31, protocol='autobahn'))
        failed = mark('autobahn')
        self.assertFalse(engine.isolated_replica_failure(failed, 31, protocol='raptr'))
        failed['network']['echo_cleanup_errors'] = [11]
        self.assertFalse(engine.isolated_replica_failure(failed, 31, protocol='autobahn'))


class AdapterContinuation(unittest.TestCase):
    """Check the real adapter phases with synthetic host RPCs and no SSH."""

    def adapter(self, test):
        owner = test()
        self.addCleanup(owner.doCleanups)
        owner.setUp()
        self.addCleanup(owner.tearDown)
        return owner

    def check_isolated(self, protocol, result, phase):
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result.get('trial_isolation', {}).get('phase'), phase)
        for record in result, json.loads(json.dumps(result)):
            self.assertTrue(engine.isolated_replica_failure(record, 4, protocol=protocol, case='healthy'))

    def test_raptr_workload_and_moonshot_native_and_verifier_errors(self):
        import failure_logs_test
        import moonshot_remote_test
        result, _, _ = self.adapter(failure_logs_test.FailureLogs).raptr_fixture()
        self.check_isolated('raptr', result, 'workload')
        for fault, phase in (('validator-exit', 'workload'), ('bad-signature', 'verification')):
            result, _ = self.adapter(moonshot_remote_test.MoonshotRemoteTest).fixture(fault=fault)
            self.check_isolated('commit-moonshot', result, phase)
            if phase == 'verification':
                self.assertIn('invalid native signature', result['error'])

    def test_native_exit_and_mysticeti_reaped_timeout(self):
        import remote_native_test
        for p in ('autobahn', 'mysticeti'):
            code = 1 if p == 'autobahn' else 124
            result, _, _ = self.adapter(remote_native_test.NativePlacement).fake_lifecycle(
                wan=True, supervisor_failure=True, protocol=p, compact=True,
                cleanup=lambda i: dict(state='finished', exit_code=code if i == 0 else 0,
                                       native_exit_codes={'primary': 101} if i == 0 and p == 'autobahn' else {}))
            self.check_isolated('mysticeti-c' if p == 'mysticeti' else p, result, 'workload')

    def test_simpleit_reaped_timeout_requires_successful_arming(self):
        import remote_native_test
        def timeout():
            return self.adapter(remote_native_test.NativePlacement).fake_lifecycle(
                wan=True, supervisor_failure=True, protocol='simpleit-mempool', compact=True,
                cleanup=lambda i: dict(state='finished', exit_code=124 if i == 0 else 0))[0]
        with patch.object(remote_native_test.remote, 'arm_prepared_shoal', side_effect=RuntimeError('no arm')):
            result = timeout()
            self.assertIn('startup_failure', result)
            self.assertFalse(engine.isolated_replica_failure(result, 4, protocol='simpleit-mempool'))
        with patch.object(remote_native_test.remote, 'arm_prepared_shoal', return_value=None):
            self.check_isolated('simpleit-mempool', timeout(), 'workload')
