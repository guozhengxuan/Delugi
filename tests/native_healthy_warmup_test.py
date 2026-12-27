"""Offline checks for continuous offered input and measured native origin cohorts."""
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import campaign_execute as engine
import remote_native
import replica_evidence
from stage_summary import OriginStages
from baselines.simpleit_remote import MempoolStages


class NativeWarmup(unittest.TestCase):
    def test_same_global_stream_per_origin_for_all_three_resolved_plans(self):
        cfg = json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_bytes())
        cfg.update(committees=[31], total_honest_input_tps=[75_000, 500_000], fault_cases=[],
                   protocols=['autobahn', 'simpleit-mempool', 'mysticeti-c'],
                   duration=dict(warmup_s=15, measure_s=30, drain_s=5), useful_transaction_bytes=25)
        cfg['protocol_options'] = {p: cfg['protocol_options'][p] for p in cfg['protocols']}
        for p in cfg['protocols']:
            for rate in cfg['total_honest_input_tps']:
                resolved = engine.adapters.resolve(cfg, p, 31, rate, 'healthy')
                options = engine.native_settings(resolved)
                options.pop('network')
                name = engine.NATIVE_ROLES[p]
                native = remote_native.native.settings(options, 31, name)
                self.assertEqual(native['counts'], resolved['allocation']['counts'])
                self.assertEqual(native['counts'], [(rate*45+30-i)//31 for i in range(31)])
                self.assertTrue(remote_native.compact_drain(name, native))
                if p == 'autobahn':
                    self.assertEqual((native['warmup'], native['duration']), (15,30))
                    argv = remote_native.native.application(p, Path('tmp'), 0, native, sys.executable, 1)
                    for key, value in (('--warmup-us', 15_000_000), ('--duration-us', 30_000_000),
                                       ('--global-rate', rate)):
                        self.assertEqual(argv[argv.index(key)+1], str(value))
                else:
                    self.assertEqual((native['warmup'], native['duration'], native['discard_prefix_s']), (0,45,15))

    def test_malformed_treatment_rejected(self):
        for p in ('simpleit-mempool','autobahn'):
            opts = dict(population_profile='compact-n10-n50-v1', case='healthy', rate=75_000,
                        duration=30, warmup=15, drain=5)
            if p == 'simpleit-mempool':
                opts.update(duration=45, warmup=0, discard_prefix_s=15)
            for change in (dict(faulty=[1]), dict(case='silent-first-leader'), dict(drain=6),
                           dict(duration=61), dict(omit_replica=0), dict(discard_prefix_s=True)):
                with self.assertRaises(ValueError):
                    remote_native.native.settings(opts | change, 31, p)

    def test_autobahn_global_plan_schedules_the_full_stream_without_socket_access(self):
        with tempfile.TemporaryDirectory() as directory:
            # The cutoff is in the past. The finite origin plan still includes
            # every scheduled request even when zero admissions are possible.
            args = SimpleNamespace(epoch_ns=0, warmup_us=1_000_000, duration_us=2_000_000, drain_us=0,
                rate=2, global_rate=5, honest_origins='0,1,2,3', origin=0, planned_counts='4,4,4,3',
                useful_bytes=25, address='127.0.0.1:1', workers=1, observer_dir=Path(directory),
                output=Path(directory)/'ledger.json')
            observer = remote_native.native.autobahn_cohort
            with patch.object(observer.socket, 'create_connection') as connect, \
                    patch.object(observer.time, 'clock_gettime_ns', return_value=4_000_000_000):
                ledger = observer.collect(args)
            connect.assert_not_called()
            self.assertEqual([r['scheduled_us'] for r in ledger['requests']], [0,800000,1600000,2400000])
            self.assertEqual(ledger['window_start_us'], 1_000_000)

    def test_simpleit_prefix_credit_is_checked_but_excluded_from_stages(self):
        stages = MempoolStages(0, 'nonce', [dict(event='apply', cuts=[dict(round=1)],
            accepted_us=[220], committed_us=230)], window_start_us=100)
        for i in range(2):
            stages.request(dict(origin=0, request_id=str(i), sequence=i, scheduled_us=99+i, admitted_us=110,
                                batch_ready_us=200, materialized_us=240))
        def output(i):
            return dict(round=1, materialized_us=240, transactions=[
                dict(origin=0, sequence=i, own_credit=True, first_seen=True, request_id=str(i))])
        stages.output(output(1))
        with self.assertRaisesRegex(ValueError, 'no output credit'):
            stages.report()
        stages.output(output(0))
        report = stages.report()
        self.assertEqual((report['scheduled'], report['completed'], report['total_us']), (1,1,130))

    def test_uneven_global_schedule_excludes_warmup_and_counts_drain_separately(self):
        for p in ('autobahn','simpleit-mempool'):
            result = dict(hosts={})
            reports = []
            for i in range(4):
                rows = []
                for seq, pos in enumerate(range(i, 15, 4)):
                    at = pos*200_000
                    done = {4:1_000_000, 13:3_000_000, 14:None}.get(pos, at+20_000)
                    rows.append(dict(origin=i, sequence=seq, id=str(seq), scheduled_us=at,
                                useful_bytes=25, admitted_us=at+1, batch_ready_us=at+2, materialized_us=done))
                ledger = dict(window_start_us=0, window_end_us=3_000_000, observed_us=8_000_000)
                stages = OriginStages(p, i, 'nonce')
                for row in rows:
                    if row['scheduled_us'] >= 1_000_000:
                        stages.add(row['admitted_us'], row['materialized_us'], [None]*3)
                proof = dict(replicas=[dict(complete_slots=1, slow_slots=1, fast_slots=0)])
                result['hosts'][i] = dict(result=dict(origin_stages=stages.report(), native_output=dict(proof=proof)))
                reports.append(replica_evidence.summarize(p, 'nonce', i, ledger, rows, [],
                    binding=dict(committee='same'), size=25, count=len(rows), warmup_us=1_000_000))
            cfg = dict(correct=list(range(4)), counts=[4,4,4,3], useful_bytes=25, use_fast_path=False)
            if p == 'autobahn':
                cfg.update(duration=2, warmup=1)
            else:
                cfg.update(duration=3, warmup=0, discard_prefix_s=1)
            replica_evidence.native_finish(result, p, cfg, 'nonce', {}, reports)
            cohort = result['cohort']
            self.assertEqual(result['warmup_us'], 1_000_000)
            self.assertEqual((cohort['scheduled'],cohort['completed'],cohort['window']['completion_count']), (10,9,8))
            self.assertEqual(cohort['warmup']['outputs_during_measurement'], 1)
            self.assertEqual([r['scheduled'] for r in reports], [2,3,3,2])

    def test_autobahn_report_validates_native_window_before_slicing(self):
        from baselines import native_cohort_store
        from cohort_store import sha_file
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'observer').mkdir()
            (root/'observer/committee.json').write_text('{}')
            (root/'ledger.json').write_text('{}')
            digest = sha_file(root/'ledger.json')
            proof = dict(id=0, transactions=2, output_sha256='outputs')
            native = dict(journal_sha256=digest, committee_sha256=digest, proof=dict(replicas=[proof]))
            ledger = dict(window_start_us=1_000_000, window_end_us=3_000_000, observed_us=8_000_000,
                          native_receipt=dict(output_count=2, output_sha256='outputs'),
                          native_evidence=dict(sha256=digest))
            cfg = dict(warmup=1, duration=2, counts=[2], useful_bytes=25)
            request = dict(protocol='autobahn', nonce='nonce', settings=cfg, host=dict(replica=0),
                           plan_sha256='plan')
            state = dict(status='completed', replica=0, cohort_archive=dict(sha256='index'), native_output=native)
            rows = [dict(sequence=i, origin=0, request_id=str(i), scheduled_us=t, admitted_us=t+1,
                         useful_bytes=25, batch_ready_us=t+3, materialized_us=t+40)
                    for i,t in enumerate((999_999,1_000_000))]
            archive = SimpleNamespace(index_sha256='index', ledgers={0:ledger},
                                      rows=lambda i, table: rows if table == 'requests' else [])
            with patch.object(native_cohort_store, 'ShardedArchive', return_value=archive), \
                    patch.object(native_cohort_store, 'prefix_agreement') as check:
                report = replica_evidence.native_report(root, request, state)
                check.assert_called_once_with(archive, [0])
                self.assertEqual(report['scheduled'], 1)
                self.assertEqual(report['warmup']['outputs_during_measurement'], 1)
                ledger['window_start_us'] = 0
                with self.assertRaisesRegex(ValueError, 'warmup boundary'):
                    replica_evidence.native_report(root, request, state)
