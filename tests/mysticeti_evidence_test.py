"""Signed WAL -> local origin evidence -> controller reduction, no cloud calls."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import remote_native as remote
import replica_evidence as evidence
from mysticeti_wal_test import PrefixFixture
from mysticeti_receipts_test import Fixture


class MysticetiEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.cfg = dict(correct=[0, 1], counts=[2, 2], useful_bytes=8, case='healthy',
                        population_profile='compact-n10-n50-v1', duration=2, rate=2,
                        drain=5, warmup=0, discard_prefix_s=1, faulty=[], omit_replica=None,
                        pause_replica=None)

    def fixture(self, i, *, late=False, shorter=False, preplay=False):
        host = self.base / str(i)
        host.mkdir()
        f = PrefixFixture(host)
        self.addCleanup(f.close)
        local = 3 if not i else 0
        f.fixture = b = Fixture(host/'observer', i, count=2, admitted=local,
                                ready=local, seen=local, eligible=local if not preplay else 1)
        b.header['streams'].clear()
        for name, bits in dict(admitted=local, ready=local, eligible=local if not preplay else 1,
                               seen=local, window_admitted=local,
                               window_completed=1 if (late or preplay) and i==0 else local).items():
            b.bits(name, i, bits)
        b.bits('materialized', 0, 1 if shorter else 3)
        b.bits('materialized', 1, 0)
        b.header.update(window_end_us=2_000_000, requested_us=7_000_000, frozen_us=7_000_005)
        b.start.update(window_end_us=2_000_000, observed_us=7_000_000)
        rows = [dict(b.start, elapsed_us=0, event='start', rate=1, global_rate=2, honest_origin_count=2,
                     origin_rank=i, population_profile=self.cfg['population_profile'])]
        def stage(seq, event, at):
            identity = remote.native.mysticeti.cohort_request_id(0, seq, 8)
            return dict(origin=0, sequence=seq, useful_bytes=8, event=event, request_id=identity, elapsed_us=at)
        if i == 0:
            rows += [stage(0, 'admitted', 100), stage(0, 'batch_ready', 200)]
            if not preplay:
                rows += [stage(1, 'admitted', 1_000_100), stage(1, 'batch_ready', 1_000_200)]
        for n in range(1 if shorter else 3):
            seq = min(n, 1)
            tx = b'\0'*8 + b'DLGCOH01' + struct.pack('<QQQ', 0, seq, 8) + bytes(range(seq, seq+8))
            ref, raw = f.block(n+1, [tx])
            f.append(ref, raw, [tx])
            at = 1_100_000 if n == 0 else (7_000_002 if late else 1_200_000) + n
            rows += [dict(f.journal[-2], elapsed_us=at),
                     dict(f.journal[-1], elapsed_us=at, origin_eligible=None if i else not (preplay and seq))]
            if n == 1 and preplay and not i:
                rows += [stage(1, 'admitted', at), stage(1, 'batch_ready', at), stage(1, 'not_admitted', at)]
        f.save()
        if not late and not preplay:
            b.header.update(requested_us=2_100_000, frozen_us=2_100_001)
            (host/'observer/header.json').write_text(json.dumps(b.header))
            for marker in ('ready','release'):
                (host/f'observer/drain.{marker}').touch()
        genesis = host/'fixture/genesis'
        (genesis/f'storage-{i}').mkdir(parents=True)
        f.path.rename(genesis/f'storage-{i}/wal')
        (genesis/'committee.yaml').write_text(''.join('  public_key:\n' + ''.join(
            f'  - {v}\n' for v in public) for public in f.keys))
        (host/'cohort.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
        request = dict(settings=self.cfg, protocol='mysticeti', nonce='trial', plan_sha256='a'*64,
                       host={'replica': i})
        return host, request

    def verify(self, host, req):
        i = req['host']['replica']
        remote.proofs.freeze_mysticeti(host, [])
        self.assertTrue((host/'observer/drain.closed').exists())
        native = remote.proofs.verify_mysticeti(host, i, self.cfg)
        return dict(status='completed', replica=i, native_output=native)

    def prepare(self, **opts):
        reports = []
        result = dict(hosts={}, adaptive_drain=dict(ready=[0,1], release_sent=[0,1]))
        ceremony = {}
        for i in range(2):
            host, req = self.fixture(i, **(opts if not i else dict(shorter=True)))
            state = self.verify(host, req)
            reports.append(evidence.native_report(host, req, state))
            result['hosts'][i] = dict(result=state)
            ceremony[str(i)] = dict(committee_sha256=state['native_output']['committee_sha256'])
        return result, ceremony, reports

    def reduce(self, result, ceremony, reports):
        evidence.native_finish(result, 'mysticeti', self.cfg, 'trial', ceremony, reports)
        return result

    def test_signed_unequal_prefix_warmup_carry_in_duplicates_and_gaps(self):
        result = self.reduce(*self.prepare())
        cohort = result['cohort']
        self.assertEqual((cohort['scheduled'],cohort['admitted'],cohort['completed']), (2,1,1))
        self.assertEqual(cohort['window']['completion_count'], 1)
        self.assertEqual(cohort['warmup']['outputs_during_measurement'], 1)
        self.assertEqual(cohort['admission_to_output']['p50']['value_ms'], 199.901)
        self.assertEqual(result['output_gaps'][0]['first_output_ms'], 200.001)
        self.assertEqual(cohort['agreement']['common_blocks'], 1)
        self.assertEqual(cohort['agreement']['native_order_fidelity']['status'], 'verified')
        self.assertEqual(result['observer_finite_output_receipt']['all_correct_completed'], 1)
        self.assertEqual(cohort['origins'][0]['drain_us'], 100001)

    def test_compact_summary_rpc_uses_only_the_local_frozen_journal(self):
        self.assertTrue(remote.compact_drain('mysticeti', self.cfg))
        for change in ({'drain': 4}, {'faulty': [1]}, {'case': 'silent-first-leader'},
                       {'omit_replica': 1}, {'population_profile': None}):
            self.assertFalse(remote.compact_drain('mysticeti', self.cfg | change))
        host, req = self.fixture(0)
        state = self.verify(host, req)
        (host/'result.json').write_text(json.dumps(state))
        with patch.object(remote, 'checked_root', return_value=host):
            reply = remote.rpc(req | {'action': 'summary'})
        self.assertEqual(reply['report']['completed'], 1)
        self.assertEqual(reply['report']['protocol'], 'mysticeti-c')
        self.assertNotIn('request_id', json.dumps(reply))
        self.assertFalse((host/'cohorts').exists())

    def test_capture_then_replay_real_signed_wals_without_worker_or_ssh(self):
        plan = dict(protocol='mysticeti', nonce='trial', defer_verification=True,
                    hosts=[dict(replica=i, budget={}) for i in range(2)], settings=self.cfg,
                    build_recipe=dict(kind=remote.unified.KIND), pin={},
                    runtime_sources={p: remote.prep.sha(remote.prep.ROOT/p) for p in remote.RUNTIME_FILES})
        remote.prep.json_file(self.base/'plan.json', plan)
        preflight = dict(python_sha256='e'*64)
        result = dict(hosts={0: preflight, 1: preflight}, configuration_archives={}, status='captured',
                      nonce='trial', plan_sha256=remote.prep.sha(self.base/'plan.json'),
                      network=dict(backend='observed-provider-wan-v1', synthetic_network_changes=False,
                                   cleanup=dict(synthetic_network_changes=False)),
                      adaptive_drain=dict(ready=[0,1], release_sent=[0,1]), transfers={}, cleanup={})
        for i in range(2):
            host, req = self.fixture(i, shorter=bool(i))
            req.update(defer_verification=True, plan_sha256=result['plan_sha256'])
            remote.proofs.freeze_mysticeti(host, [])
            remote.prep.json_file(host/'result.json', dict(status='captured', replica=i,
                                   preflight=preflight, epoch_monotonic_ns=100))
            remote.prep.json_file(host/'process.json', dict(nonce='trial', binary_sha256='e'*64,
                                  owned_group_cleanup=dict(group_empty=True), exit_code=0, timed_out=False))
            committee = remote.prep.sha(host/'fixture/genesis/committee.yaml')
            result['configuration_archives'][str(i)] = dict(committee_sha256=committee)
            (host/'fixture/genesis/private-config-0.yaml').write_text('must stay on host')

            def dispatch(command, **kwargs):
                remote.export_evidence(json.loads(kwargs['input']), kwargs['stdout'])

            conn = Mock()
            conn.command.side_effect = dispatch
            with patch.object(remote, 'checked_root', return_value=host):
                result['transfers'][i] = remote.native_capture.download(self.base, i, conn, [], req, 30)
            result['cleanup'][i] = dict(state='finished', exit_code=0)
            shutil.rmtree(host)
        remote.failure_logs.confirm_cleanup(result, [0,1], result['network'],
            protocol='mysticeti-c', phase='postprocess')
        with patch.object(remote.unified, 'validate_binding'), patch.object(remote.Connection, 'command',
                side_effect=AssertionError('SSH attempted after release')):
            finished = remote.verify_captured(self.base, json.loads(json.dumps(result)), None)
            self.assertEqual(finished['status'], 'completed')
            self.assertEqual(finished['cohort']['admission_to_output']['p50']['value_ms'], 199.901)
            self.assertEqual(finished['agreement']['native_order_fidelity']['status'], 'verified')
            tampered = deepcopy(result)
            tampered['transfers'][1]['sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'hash differs'):
                remote.verify_captured(self.base, tampered, None)
            del result['transfers'][1]
            with self.assertRaisesRegex(ValueError, 'inventory'):
                remote.verify_captured(self.base, result, None)
        self.assertFalse(list(self.base.glob('replay-*')))

    def test_late_append_is_replayed_but_censored_at_deadline(self):
        result = self.reduce(*self.prepare(late=True))
        cohort = result['cohort']
        self.assertEqual(cohort['origins'][0]['drain_us'], 5_000_000)
        self.assertEqual(cohort['admitted_unfinished'], 1)
        self.assertEqual(cohort['admission_to_output']['p50']['status'], 'censored')
        self.assertEqual(result['observer_finite_output_receipt']['local_completed'], 2)

    def test_preadmission_duplicate_and_failed_enqueue_never_earn_credit(self):
        result = self.reduce(*self.prepare(preplay=True))
        self.assertEqual(result['cohort']['admitted_unfinished'], 1)
        self.assertEqual(result['cohort']['admitted'], 1)
        self.assertEqual(result['cohort']['completed'], 0)

    def test_early_freeze_requires_both_local_markers_and_unanimity(self):
        host, req = self.fixture(0)
        (host/'observer/drain.ready').unlink()
        with self.assertRaisesRegex(ValueError, 'drain'):
            self.verify(host, req)

    def test_native_early_freeze_rejected_for_incomplete_admission_set(self):
        host, req = self.fixture(0, preplay=True)
        for name in ('ready', 'release'):
            (host/f'observer/drain.{name}').touch()
        with self.assertRaisesRegex(ValueError, 'pending admissions'):
            self.verify(host, req)

    def test_controller_checks_release_committee_and_reader(self):
        result, ceremony, reports = self.prepare()
        for category in ('ready', 'release_sent'):
            bad = deepcopy(result)
            bad['adaptive_drain'][category] = [0]
            with self.assertRaisesRegex(ValueError, 'early freeze'):
                self.reduce(bad, ceremony, reports)
        bad = deepcopy(result)
        bad['hosts'][1]['result']['native_output']['proof']['reader_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'binding'):
            self.reduce(bad, ceremony, reports)
        bad = deepcopy(ceremony)
        bad['1']['committee_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'committees'):
            self.reduce(result, bad, reports)

    def test_checkpoint_overlap_checked_even_with_valid_terminal_proofs(self):
        result, ceremony, reports = self.prepare()
        reports[0]['prefix'][0]='1'*64
        reports[0].pop('sha256')
        reports[0]['sha256'] = evidence.fingerprint(reports[0])
        with self.assertRaisesRegex(ValueError, 'inconsistent verified output prefix'):
            self.reduce(result, ceremony, reports)

    def test_post_replay_admission_tamper_is_rejected(self):
        host, req = self.fixture(0)
        state = self.verify(host, req)
        path = host/'cohort.jsonl'
        path.write_text(path.read_text().replace('"elapsed_us": 100,', '"elapsed_us": 105,').replace(
            '"elapsed_us": 100}', '"elapsed_us": 105}'))
        with self.assertRaisesRegex(ValueError, 'journal changed'):
            evidence.native_report(host, req, state)


if __name__ == '__main__':
    unittest.main()
