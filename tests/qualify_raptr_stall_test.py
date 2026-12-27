import signal
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import qualify_raptr_stall as q


def cohort(scheduled=300_000, admitted=300_000, completed=300_000, window=298_500):
    latency = dict(value_ms=60, status='observed')
    samples = [{'pending_admitted': 0} for _ in range(11)]
    samples[-1]['pending_admitted'] = admitted - window
    return dict(scheduled=scheduled, admitted=admitted, completed=completed,
                unfinished=scheduled-completed, unadmitted=scheduled-admitted,
                admitted_unfinished=admitted-completed,
                warmup=dict(outputs_during_measurement=35_767),
                admission_to_output=dict(p50=latency, p95=latency, p99=latency),
                window=dict(completion_count=window, unique_completion_tps=window/30,
                            pending_at_end=admitted-window, stability=dict(samples=samples)))


class StallQualificationTest(unittest.TestCase):
    def test_load_and_fault_profiles_only_bind_loopback(self):
        for rate, stall in ((10000, False), (25000, False), (10000, True)):
            cfg = q.config(Path('preview'), rate, stall, preview=True)
            self.assertEqual(cfg['finite_workload']['counts'], [45*rate//4]*4)
            self.assertEqual(cfg['finite_workload']['useful_bytes'], 25)
            self.assertEqual((cfg['measurement_duration_ms'], cfg['drain_ms']), (45000, 5000))
            self.assertTrue(all(a.startswith('127.0.0.1:') for a in cfg['addresses']))
            self.assertEqual(cfg['delta_ms'], 2000)
            self.assertEqual(cfg['limits']['ingress_capacity'], 65536)
            self.assertEqual(cfg['quorum_store']['sender_max_num_batches'], 4)
            self.assertEqual(cfg['quorum_store']['sender_max_total_txns'], 2000)
            self.assertTrue(cfg['network_pipeline']['parallel_verification'])
            self.assertNotIn('max_qs_verification_lanes', cfg['network_pipeline'])
            self.assertEqual(cfg['transport'].get('max_outstanding_bytes'), q.CAP*3 if stall else None)
        with self.assertRaises(ValueError):
            q.config(Path('preview'), 25000, True, preview=True)

    def test_reject_warmup_only_and_drain_only(self):
        for population in (cohort(2_250_000, 21_140, 0, 0), cohort(window=0)):
            self.assertFalse(q.assess(population, 10000, {})['accepted'])

    def test_reject_one_extra_pending_transaction_over_limit(self):
        self.assertTrue(q.assess(cohort(), 10000, {})['accepted'])
        self.assertFalse(q.assess(cohort(window=298_499), 10000, {})['accepted'])
        self.assertFalse(q.assess(cohort(admitted=296_999, completed=296_999, window=296_999),
                                  10000, {})['accepted'])

    def test_stall_must_exercise_pressure_and_recover(self):
        rows = [dict(terminal_error=None, resource_exhaustions=0, highest_round=10,
                     admitted=100, completed=100, scheduled=100,
                     sections_at_window_end=60, sections=65, peers={'3': {'stalls': 1}})
                for _ in range(4)]
        gate = dict(accepted=True)
        self.assertEqual(q.verdict(rows, gate, True), [])
        rows[3]['sections'] = 59
        self.assertIn('prefix', q.verdict(rows, gate, True)[0])
        rows[3]['sections'] = 65
        rows[0]['completed'] = 98
        self.assertIn('origin 0', q.verdict(rows, gate, True)[0])
        rows[0]['completed'] = 100
        for r in rows:
            r['peers']['3']['stalls'] = 0
        self.assertIn('isolation', q.verdict(rows, gate, True)[0])
        rows[3]['terminal_error'] = 'fatal'
        self.assertIn('terminal', q.verdict(rows, gate, False)[0])

    def test_resume_after_failed_pause_observation_or_disk_failure(self):
        for failed_pause in (True, False):
            child = mock.Mock(id=3)
            child.process.poll.return_value = None
            if failed_pause:
                child.pause.side_effect = TimeoutError('stop observation')
            else:
                child.pause.return_value = {}
            stop = mock.Mock()
            stop.wait.return_value = False
            with mock.patch.object(q.native, 'atomic_json', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    q.controlled_stop(child, 0, stop, Path('pause.json'))
            child.owned.send.assert_called_once_with(signal.SIGCONT)

    def test_cancel_before_pause_never_sends_signal(self):
        child = mock.Mock(id=3)
        stop = mock.Mock()
        stop.wait.return_value = True
        with self.assertRaises(RuntimeError):
            q.controlled_stop(child, 0, stop, Path('pause.json'))
        child.pause.assert_not_called()
        child.owned.send.assert_not_called()

    def test_pause_starts_in_measurement_and_duration_is_observed(self):
        child = mock.Mock(id=3)
        child.pause.return_value = dict(stop_sent_us=17_000_010, stop_observed_us=17_001_000)
        def resume(observation, timeout):
            observation.update(status='completed', resume_outcome='running_observed',
                               resume_observed_us=32_002_000, observed_paused_lower_bound_us=15_000_000)
        child.resume.side_effect = resume
        stop = mock.Mock()
        stop.wait.return_value = False
        with mock.patch.object(q.native, 'clock_us', side_effect=[0, 17_001_000]), \
                mock.patch.object(q.native, 'atomic_json'):
            obs = q.controlled_stop(child, q.WARMUP_US, stop, Path('pause.json'))
        self.assertEqual(obs['target_us'], 17_000_000)
        self.assertEqual(stop.wait.call_args_list, [mock.call(17.0), mock.call(15.0)])
        child.resume.assert_called_once()
        child.owned.send.assert_not_called()


if __name__ == '__main__':
    unittest.main()
