"""Healthy 8-vCPU treatments and origin-clock prefix accounting, entirely offline."""
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import healthy_profile as profiles
import campaign_adapters
import campaign_execute
import campaign_plot
import compact_campaign
import replica_evidence as evidence
import sweep_results as results
from baselines import native_placement


class HealthyProfiles(unittest.TestCase):
    def test_all_treatments_and_rate_cells(self):
        for n in (31, 50):
            for series in profiles.SERIES:
                with self.subTest(n=n, series=series):
                    params = profiles.profile(n, series)
                    cfg = profiles.parameters(params)
                    compact_campaign.validate(cfg)
                    self.assertEqual(cfg['host_vcpus'], 8)
                    self.assertEqual(cfg['duration'], dict(warmup_s=15, measure_s=30, drain_s=5))
                    self.assertTrue(cfg['tcp_window']['retain_after_idle'])
                    for protocol in cfg['protocols']:
                        opts = cfg['protocol_options'][protocol]
                        for rate in cfg['total_honest_input_tps']:
                            r = campaign_adapters.resolve(cfg, protocol, n, rate)
                            self.assertEqual(r['allocation']['total_requests'], rate*45)
                            effective = r['effective']
                            self.assertEqual(effective['remote_evidence'], 'replica-local-v1')
                            self.assertTrue(effective.get('transport', effective)['preconnect'])
                            if protocol in ('simpleit-mempool', 'autobahn'):
                                values = campaign_execute.native_settings(r)
                                self.assertEqual(values.pop("network"), dict(delay_ms=0, rate_mbps=1000))
                                native_cfg = native_placement.settings(values, n, protocol)
                                self.assertEqual(native_cfg['counts'], r['allocation']['counts'])
                            if protocol == 'simpleit-mempool':
                                native = campaign_execute.native_settings(r)
                                self.assertEqual((native['duration'], native['discard_prefix_s']), (45, 15))
                                lane = series == 'simpleit-mempool-threshold'
                                self.assertEqual((native['threshold_signatures'], native['threshold_lanes_only']), (lane, lane))
                            elif protocol == 'autobahn':
                                native = campaign_execute.native_settings(r)
                                self.assertEqual((native['warmup'], native['duration']), (15,30))
                                self.assertTrue(native['preconnect'])
                                self.assertEqual(native['use_fast_path'], series != 'autobahn-slow')
                            elif protocol == 'commit-moonshot':
                                self.assertEqual(opts['dissemination'], 'shared' if series.endswith('shared') else 'local')
                            elif protocol == 'raptr':
                                self.assertEqual('latency_trace' in opts, series == 'diagnostics')
                                self.assertTrue(all(opts['network_pipeline'].values()))
                                self.assertEqual(opts['quorum_store']['batch_generation_poll_interval_ms'],
                                                 50 if series == 'raptr-50ms' else 150)
                            elif protocol == 'delugi':
                                self.assertEqual('causal_trace' in opts, series == 'diagnostics')
                                self.assertEqual(opts['proposal_compression'], 'zstd-1')

    def test_cannot_label_a_hybrid_or_non_preconnected_primary_as_healthy(self):
        cfg = profiles.parameters(profiles.profile(31, 'headline'))
        cfg['protocol_options']['commit-moonshot']['dissemination'] = 'simpleit'
        with self.assertRaises(ValueError):
            campaign_adapters.resolve(cfg, 'commit-moonshot', 31, 2000)
        del cfg['host_vcpus']
        cfg['shared_transport']['preconnect'] = False
        with self.assertRaisesRegex(ValueError, 'always preconnects'):
            campaign_adapters.resolve(cfg, 'simpleit-mempool', 31, 2000)

    def test_resource_and_warmup_contract(self):
        cfg = profiles.parameters(profiles.profile(31, 'headline'))
        with self.assertRaisesRegex(ValueError, 'Fabric'):
            campaign_execute.validate_authorization(dict(config=cfg), {})
        for control, field, value in [('duration','warmup_s',0), ('duration','measure_s',10),
                                      ('tcp_window','retain_after_idle',False),
                                      ('shared_transport','preconnect',False)]:
            with self.assertRaises(ValueError):
                compact_campaign.validate({**cfg, control:{**cfg[control], field:value}})

    def test_curve_never_joins_different_builds_or_dissemination(self):
        row = dict(protocol='commit-moonshot', nodes=31, rate=2000, phase='coarse', case='healthy',
                   status='verified', host_vcpus=8, dissemination='local', goodput_tps=1900,
                   warmup_s=15, profile_sha256='a'*64)
        archive = {'commit-moonshot': {'archive': {'sha256': 'f'*64}}}
        for bindings in (archive, {'artifacts':archive}):
            [r] = results.trial_rows(dict(rows=[row], identity=dict(bindings=bindings)))
            self.assertEqual(r['build_binding_sha256'], 'f'*64)
            for field, value in (('profile_sha256', 'b'*64), ('build_binding_sha256', 'c'*64),
                                 ('dissemination', 'shared'), ('warmup_s', 0)):
                with self.assertRaises(ValueError):
                    results.grouped([r, dict(r, rate=5000, **{field:value})])
        with self.assertRaises(ValueError):
            results.trial_rows(dict(rows=[row], identity={}))
        with self.assertRaises(ValueError):
            campaign_plot._signature_label('commit-moonshot', [r, dict(r, dissemination='shared')])


class MeasuredCohort(unittest.TestCase):
    def shard(self, protocol, i, *, early=False, duplicate=False):
        # Five globally scheduled requests per second, round-robin over four origins.
        rows = []
        for seq, position in enumerate(range(i, 15, 4)):
            s = position*200000
            done = s+20000
            if position == 4:
                done = 1000000  # warmup completion at the exact measured boundary
            if position == 13:
                done = 3000000  # measured completion at the exact drain boundary
            if position == 14:
                done = None
            rows.append(dict(origin=i, sequence=seq, id='x' if duplicate else str(seq), scheduled_us=s,
                             useful_bytes=25, admitted_us=s+1, batch_ready_us=s+2, materialized_us=done))
        ledger = dict(window_start_us=0, window_end_us=3000000, observed_us=3000010 if early else 8000000)
        return evidence.summarize(protocol, 'r', i, ledger, rows, [], binding='test', size=25,
                                  count=len(rows), warmup_us=1000000)

    def test_uneven_round_robin_carry_in_and_drain(self):
        for p in ('delugi','raptr','commit-moonshot','simpleit-mempool','autobahn'):
            result = {'status':'completed'}
            shards = [self.shard(p, i) for i in range(4)]
            c = evidence.finish(result, shards, p, 'r', [4,4,4,3], 3000000, 25, warmup_us=1000000)
            self.assertEqual((c['scheduled'], c['admitted'], c['completed']), (10,10,9))
            self.assertEqual(c['window']['completion_count'], 8)
            self.assertEqual(c['warmup']['outputs_during_measurement'], 1)
            self.assertEqual([s['scheduled'] for s in shards], [2,3,3,2])
            result['reduction'] = dict(cohort=c)
            metrics = results.metrics(result, dict(protocol=p, nodes=4, duration_s=2, rate=5))
            self.assertEqual((metrics['goodput_tps'], metrics['window_all_origin_tps']), (4,4.5))

    def test_premature_censor_and_warmup_duplicate_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'premature'):
            self.shard('delugi', 2, early=True)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.shard('raptr', 1, duplicate=True)

    def test_local_gap_count_excludes_warmup_carry_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = sqlite3.connect(Path(tmp)/'cohort.sqlite')
            db.executescript('''
                CREATE TABLE windows(replica, start, end, correct);
                CREATE TABLE requests(origin, scheduled, admitted, done);
                INSERT INTO windows VALUES (0,1000,2000,1);
                INSERT INTO requests VALUES (0,500,600,1100), (0,1200,1250,1500);
            ''')
            db.close()
            c = dict(origins=[dict(origin=0, window_completion_count=1, scheduled=1)],
                     window=dict(completion_count=1))
            r = results.with_output_gaps(dict(cohort=c,warmup_us=1000), tmp)
            self.assertEqual(r['output_gaps'][0]['first_output_ms'], .5)
