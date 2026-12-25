"""Offline coverage of sparse workloads and paired TCP treatments."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'benchmark')]
import campaign_adapters
import compact_campaign as campaign
from bench.config import parameters


class ExplicitSchedule(unittest.TestCase):
    def setUp(self):
        self.params = json.loads((ROOT / 'benchmark/parameters.monitored-n31.example.json').read_bytes())
        self.entries = [
            dict(protocol='commit-moonshot', rate=50_000,
                 tcp_window=dict(retain_after_idle=enabled, sample_ms=100))
            for enabled in (False, True)
        ] + [dict(protocol='raptr', rate=rate) for rate in (10_000, 20_000, 50_000)] + [
            dict(protocol=name, rate=100_000) for name in ('delugi', 'simpleit-mempool', 'autobahn')]
        self.params['bench'].update(rate=[10_000, 20_000, 50_000, 100_000], schedule=self.entries)
        # Exercise the planner with a fixed identity without requiring a paper checkout.
        spec = {'wire_profile': campaign.spec_provenance.RECOVERY_WIRE_PROFILE, 'files': []}
        pin = patch.object(campaign.spec_provenance, 'validate_spec',
                           return_value=(None, b'fixture', spec, None, []))
        pin.start()
        self.addCleanup(pin.stop)

    def test_schedule_exhausts_the_plan_in_order(self):
        plan = campaign.create_plan(parameters(self.params))
        self.assertEqual((plan['trial_count'], plan['supplemental_limit']), (8, 0))
        trials = plan['trials']
        self.assertEqual(len({trial['id'] for trial in trials}), 8)
        for i, (entry, trial) in enumerate(zip(self.entries, trials, strict=True)):
            self.assertEqual((trial['ordinal'], trial['nodes'], trial['case'], trial['repeat']),
                             (i, 31, 'healthy', 0))
            self.assertEqual((trial['protocol'], trial['total_honest_input_tps']),
                             (entry['protocol'], entry['rate']))
            self.assertEqual(trial.get('tcp_window'), entry.get('tcp_window'))
        self.assertEqual(campaign.validate_plan(json.loads(json.dumps(plan))), plan)
        self.entries[0], self.entries[1] = self.entries[1], self.entries[0]
        changed = campaign.create_plan(parameters(self.params))
        self.assertNotEqual(plan['plan_sha256'], changed['plan_sha256'])
        self.assertNotEqual(trials[0]['id'], changed['trials'][0]['id'])
        trials[0]['tcp_window']['retain_after_idle'] = True
        with self.assertRaises(ValueError):
            campaign.validate_plan(plan)
        with self.assertRaises(ValueError):
            campaign.trial_config(plan['config'], trials[0])

    def test_policy_is_isolated_even_with_a_global_default(self):
        default = dict(retain_after_idle=None, sample_ms=200)
        self.params['node']['tcp_window'] = default
        plan = campaign.create_plan(parameters(self.params))
        original = copy.deepcopy(plan)
        resolved = campaign_adapters.resolve_plan(plan)
        for trial, entry, row in zip(plan['trials'], self.entries, resolved, strict=True):
            self.assertEqual(row['trial_id'], trial['id'])
            self.assertEqual(row['effective']['tcp_window'], entry.get('tcp_window', default))
            self.assertEqual(sum(row['allocation']['counts']), 30 * entry['rate'])
        self.assertEqual(plan, original)

    def test_grid_without_schedule_keeps_existing_trial_shape(self):
        del self.params['bench']['schedule']
        plan = campaign.create_plan(parameters(self.params))
        self.assertEqual(plan['trial_count'], 20)
        for trial in plan['trials']:
            self.assertEqual(set(trial), {'nodes', 'protocol', 'case', 'total_honest_input_tps',
                                          'repeat', 'ordinal', 'id'})
            self.assertIs(campaign.trial_config(plan['config'], trial), plan['config'])

    def test_no_implicit_expansion_or_ignored_fields(self):
        for change in (dict(nodes=[4, 31]), dict(runs=2), dict(fault_rate=1000),
                       dict(faults=1, cases=['healthy', 'silent-first-leader']),
                       dict(refinement={'max_points': 1}), dict(schedule=[]), dict(schedule=None),
                       dict(schedule=self.entries[:-1]), dict(schedule=self.entries[:2] + self.entries[3:]),
                       dict(schedule=self.entries + [self.entries[0]]),
                       dict(schedule=self.entries + [self.entries[-1]])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                parameters(dict(self.params, bench=dict(self.params['bench'], **change)))
        config = parameters(self.params)
        with self.assertRaises(ValueError):
            campaign.validate(dict(config, supplemental_points_or_reruns_per_curve=1))

    def test_bad_entry_or_ambiguous_pair_is_rejected(self):
        for entry in (None, {}, dict(self.entries[0], nodes=4), dict(self.entries[0], rate=5_000),
                      dict(self.entries[0], rate=50_000.0), dict(self.entries[0], protocol='unknown'),
                      dict(self.entries[0], tcp_window=None), self.entries[1],
                      dict(protocol='commit-moonshot', rate=50_000),
                      *(dict(self.entries[0], tcp_window=dict(retain_after_idle=value, sample_ms=period))
                        for value, period in [(False, 200), (False, 1), (None, 100), (0, 100)])):
            schedule = [entry] + self.entries[1:]
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                parameters(dict(self.params, bench=dict(self.params['bench'], schedule=schedule)))
