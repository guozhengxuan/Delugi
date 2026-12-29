"""No provider or SSH. Exercise the real campaign transitions and replay checks."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import campaign_execute as execution
import failure_logs
import offline_campaign


class PostRelease(unittest.TestCase):
    def setUp(self):
        import campaign_execute_test as fixture
        self.example = fixture
        helper = fixture.Execution()
        helper.setUp()
        self.addCleanup(helper.doCleanups)
        config = helper.plan['config']
        config.update(committees=[31], fault_cases=[], duration=dict(warmup_s=0, measure_s=60, drain_s=5))
        config['network']['added_one_way_delay_ms'] = 0
        self.plan = execution.contract.create_plan(config)
        self.output = helper.root/'campaign'
        self.events = helper.events
        self.verifiers = dict(delugi={}, raptr={})
        self.auth = dict(kind='delugi-fabric-run-v1', offline_verifiers=self.verifiers,
                         settings={'keep_alive':False, 'testbeds':{'31':{'bandwidth_test':{}}}})
        self.reject = self.incomplete = False
        parent = self

        class Backend(helper.factory):
            def qualify_bandwidth(self, *args):
                raise AssertionError('synthetic traffic before trial')

            def run(self, selected, directory):
                directory.mkdir(parents=True)
                parent.events.append('capture')
                wan = dict(backend='observed-provider-wan-v1', synthetic_network_changes=False,
                           cleanup={'synthetic_network_changes':False})
                observed = dict(status='captured', network=wan,
                                transfers={i:{'sha256':'0'*64} for i in range(30 if parent.incomplete else 31)})
                failure_logs.confirm_cleanup(observed, range(31), wan, protocol=selected['protocol'], phase='postprocess')
                return observed
        self.backend = Backend

    def capture(self, admission=None):
        return execution.execute(self.plan, self.auth, self.output, backend_factory=self.backend,
                                 validate=lambda *_:{}, trial_admission=admission)

    def verify(self, directory, captured, protocol, binding):
        self.events.append('verify')
        if self.reject and self.events.count('verify') == 1:
            raise ValueError('invalid native signature')
        rate = execution.read(self.output/'resolved'/(directory.name+'.json'))['effective']['total_honest_input_tps']
        return {**captured, **self.example.result(rate)}

    def finish(self, released=True):
        with patch.object(offline_campaign, '_verify', self.verify), patch.object(execution, 'export'):
            return offline_campaign.finish(self.output, self.plan, self.verifiers, released=released)

    def test_no_credit_or_replay_until_confirmed_release(self):
        state = self.capture()
        self.assertEqual(state['status'], 'awaiting_verification', state.get('error'))
        self.assertTrue(all(r['status']=='captured' and not r.get('metrics') for r in state['rows']))
        self.assertEqual(self.events.count('capture'), 4)
        self.assertEqual(self.events[-1], ('release',31))
        with self.assertRaisesRegex(ValueError, 'release'):
            self.finish(False)
        self.assertNotIn('verify', self.events)
        state = self.finish()
        self.assertEqual(state['status'], 'completed', state['rows'][0])
        self.assertTrue(all(r['metrics']['goodput_tps']==r['rate'] for r in state['rows']))
        self.finish()
        self.assertEqual(self.events.count('verify'), 4)

    def test_failed_native_signature_isolated_after_release(self):
        self.capture()
        self.reject = True
        state = self.finish()
        self.assertEqual(state['status'], 'completed_with_failures')
        self.assertEqual([r['status'] for r in state['rows']], ['failed']+['completed']*3)
        self.assertIsNone(state['rows'][0]['metrics'])

    def test_budget_stop_preserves_preceding_download(self):
        import aliyun_policy
        auth = dict(plan_sha256=self.plan['plan_sha256'], prior_setup_fen=0,
                    monitored_budget=aliyun_policy.policy(31, 35000, 33500, 2400),
                    trial_fen=1000, trial_seconds=90)
        polls = iter([dict(sequence=1, elapsed_ms=10000, estimated_fen=2500),
                      dict(sequence=2, elapsed_ms=150000, estimated_fen=33000)])

        def admission(row, remaining):
            return aliyun_policy.admission(auth, next(polls), remaining)
        admission.binding = aliyun_policy.binding(auth)
        self.assertEqual(self.capture(admission)['status'], 'failed')
        self.assertEqual(self.events[-1], ('release',31))
        state = self.finish()
        self.assertEqual([r['status'] for r in state['rows']], ['completed']+['not_run']*3)
        self.assertEqual(self.events.count('verify'), 1)

    def test_missing_transfer_cannot_advance(self):
        self.incomplete = True
        state = self.capture()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual(self.events.count('capture'), 1)
        self.assertEqual(self.events[-1], ('release',31))

    def test_changed_seal_never_reaches_verifier(self):
        row = self.capture()['rows'][0]
        (self.output/'trials'/row['trial_id']/'capture.json').write_text('{}')
        with self.assertRaises(ValueError):
            self.finish()
        self.assertNotIn('verify', self.events)


if __name__ == '__main__':
    unittest.main()
