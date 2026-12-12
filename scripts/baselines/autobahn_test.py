#!/usr/bin/env python3
import hashlib
import importlib.util
import json
import errno
import asyncio
import socket
import threading
from unittest.mock import patch
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
import struct
import tempfile
import time
import unittest

spec=importlib.util.spec_from_file_location('autobahn_cohort',Path(__file__).with_name('autobahn_cohort.py'))
cohort=importlib.util.module_from_spec(spec);spec.loader.exec_module(cohort)
spec2=importlib.util.spec_from_file_location('autobahn_runner',Path(__file__).with_name('autobahn.py'))
runner=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(runner)
spec3=importlib.util.spec_from_file_location('autobahn_verifier',Path(__file__).resolve().parents[2]/'core/autobahn/src/verify_output.py')
verifier=importlib.util.module_from_spec(spec3);spec3.loader.exec_module(verifier)


def encoded(transactions):
    return struct.pack('<IQ',0,len(transactions))+b''.join(struct.pack('<Q',len(tx))+tx for tx in transactions)


class ReplayTests(unittest.TestCase):
    def test_view_timer_override_keeps_network_bound_and_fast_grace(self):
        parser = runner.argument_parser()
        for bound in (100, 1000):
            options = ['--bound-ms', str(bound)]
            self.assertEqual(runner.view_timeout_ms(parser.parse_args(options)), bound)
            args = parser.parse_args(options + ['--view-timeout-ms', str(10 * bound)])
            self.assertEqual(runner.view_timeout_ms(args), 10 * bound)
            self.assertEqual(args.bound_ms, bound)
            self.assertEqual(runner.autobahn_fast_path_timeout(args.bound_ms, args.fast_path_timeout_ms), bound // 4)
        for invalid in (0, -1, 2**64):
            with self.assertRaises(ValueError):
                runner.view_timeout_ms(parser.parse_args(['--view-timeout-ms', str(invalid)]))

    def test_replay_matrix_matches_mapped_regional_fixture(self):
        from autobahn_replay import link_profile
        self.assertEqual(link_profile('uniform')['matrix_ms'][2], [10,10,0,10])
        model=link_profile('regional')
        self.assertEqual(model['regions_by_native_id'], ['Frankfurt','Singapore','London','Seoul'])
        self.assertEqual(model['matrix_ms'][0], [0,79.5,6.975,97.25])
        self.assertEqual(model['matrix_ms'][2][3],111)

    def test_local_routes_keep_real_listeners_and_isolate_offline_destination(self):
        from autobahn_replay import Replay,endpoints
        from run_tcp_delay import address_tuple
        fields=(('consensus_to_consensus',),('primary_to_primary','worker_to_primary'),
                ('primary_to_worker','transactions','worker_to_worker'))
        for stress in (False,True):
            with self.subTest(stress=stress),tempfile.TemporaryDirectory() as tmp,ExitStack() as cleanup:
                root=Path(tmp);names=list('abcd')
                held=[];base=runner.allocate_base(24,held)
                for sk in held:cleanup.callback(sk.close)
                backends={s.getsockname() for s in held}
                authorities={}
                for i,name in enumerate(names):
                    ports=iter(range(base+6*i,base+6*i+6))
                    groups=[{field:f'127.0.0.1:{next(ports)}' for field in group} for group in fields]
                    authorities[name]={'stake':1,'consensus':groups[0],'primary':groups[1],'workers':{'0':groups[2]}}
                (root/'committee.json').write_text(json.dumps({'authorities':authorities}))
                (root/'keys').mkdir()
                for i in range(4):(root/'keys'/f'key-{i}.json').write_text(f'fixture-{i}')
                (root/'parameters.json').write_text('{}')
                proxy=Replay(root,names,'uniform',{1},stress,20).start()
                cleanup.callback(proxy.close)
                meta=proxy.write_roles([0,2,3],'autobahn')
                self.assertEqual(meta['silent_ids'],[1])
                listeners={server.sockets[0].getsockname() for server in proxy.servers}
                self.assertTrue(listeners.isdisjoint(backends))
                held[6].setblocking(False)
                with self.assertRaises(OSError) as rejected:held[6].accept()
                self.assertEqual(rejected.exception.errno,errno.EINVAL)
                for i,route in enumerate(proxy.routes):
                    config_dir=root/f'replay-{i}'
                    config=json.loads((config_dir/'primary-config.json').read_text())
                    self.assertEqual(config['committee_sha256'],hashlib.sha256((config_dir/'committee.json').read_bytes()).hexdigest())
                    self.assertEqual(Path(config['directory']),config_dir)
                    self.assertEqual(sorted(k.name for k in (config_dir/'keys').iterdir()),[f'key-{i}.json'])
                    for item in (f'keys/key-{i}.json','parameters.json',f'observer-{i}',f'store-{i}-primary',f'store-{i}-worker-0'):
                        self.assertTrue((config_dir/item).samefile(root/item))
                    for j,name in enumerate(names):
                        authority=route['authorities'][name]
                        if i==j or (j==1 and not stress):self.assertEqual(authority,authorities[name])
                        else:self.assertTrue(all(address_tuple(addr) in listeners for role in endpoints(authority) for addr in role.values()))
                self.assertEqual(len(listeners),72 if stress else 54)
                if stress:
                    # Hold a real accepted client at an indefinitely pending backend connect.
                    connecting=threading.Event()
                    async def held_connect(*args,**kwargs):
                        connecting.set()
                        await asyncio.Future()
                    address=proxy.routes[0]['authorities'][names[1]]['primary']['primary_to_primary']
                    with patch.object(asyncio,'open_connection',new=held_connect),socket.create_connection(address_tuple(address)) as client:
                        self.assertTrue(connecting.wait(2))
                        proxy.close()
                        report=proxy.report()
                        self.assertTrue(report['thread_stopped'])
                        self.assertTrue(report['connections'][0]['cancelled_at_cleanup'])
                        self.assertTrue(report['connections'][0]['closed'])


class NativeBatchTests(unittest.TestCase):
    def test_cutoff_preserves_only_the_emitted_prefix_of_the_first_incomplete_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            observer = root / "observer-0"
            worker = observer / "worker-0"
            worker.mkdir(parents=True)
            (observer / "primary").mkdir()
            ids = []
            for seq in range(4):
                raw = encoded([cohort.application_payload(1, seq, 8)])
                digest = hashlib.sha512(raw).digest()[:32].hex()
                (worker / f"batch-{digest}.bin").write_bytes(raw)
                ids.append(digest)
            (worker / "available.jsonl").write_text("".join(
                json.dumps(dict(digest=d, available_us=0)) + "\n" for d in ids))
            # Header 2 repeats the previously emitted batch and then adds two.
            headers = [dict(event="header", slot=1, height=i, author="a", header_id=f"h{i}",
                            parent_id=f"h{i-1}", batches=batches)
                       for i, batches in enumerate(([ids[0]], ids[:3], [ids[3]]), 1)]
            (observer / "primary/slots.jsonl").write_text("".join(
                json.dumps(row) + "\n" for row in headers + [dict(event="complete", slot=1)]))
            projection = "".join(f"H 1 {h['height']} a {h['header_id']} {h['parent_id']} "
                                 f"{','.join(h['batches'])}\n" for h in headers) + "S 1 1 fast 0,1,2,3\n"
            args = SimpleNamespace(origin=0, rate=0, planned_counts="0,4", useful_bytes=8,
                                   epoch_ns=0, warmup_us=0, duration_us=8, drain_us=2, workers=1,
                                   observer_dir=observer, output=root / "ledger.json")
            for mode in ("full", "compact"):
                for times, completed, emitted in (([5, 11], 1, 1), ([5, 10, 11], 1, 2),
                                                   ([5, 6, 7, 8], 3, 4)):
                    ticks = iter([0, *times])
                    args.cohort_observer = mode
                    with self.subTest(mode=mode, times=times), patch.object(cohort.threading.Thread, "start"), \
                            patch.object(cohort.time, "clock_gettime_ns", side_effect=lambda _: next(ticks, 11)*1000), \
                            patch.object(verifier.subprocess, "run", return_value=SimpleNamespace(stdout=projection)):
                        ledger = cohort.collect(args)
                        self.assertEqual(ledger["contiguous_headers_materialized"], completed)
                        self.assertEqual(ledger["payload_blocked_headers"], 3 - completed)
                        self.assertEqual(ledger["compact_receipt"]["output_count"], emitted)
                        self.assertEqual(verifier.replay("stub", root, 0, ledger)[0]["transactions"], emitted)
                        if mode == "full":
                            self.assertEqual([row["materialized_us"] for row in ledger["outputs"]], times[:emitted])
                        if emitted == 2:
                            self.assertEqual(ledger["partial_header_batches"], [ids[1]])
                            for bad in ([], None, 1, [ids[0]], [ids[2]], ids[1:3]):
                                with self.assertRaisesRegex(ValueError, "partial header"):
                                    verifier.replay("stub", root, 0, dict(ledger, partial_header_batches=bad))
                            del ledger["partial_header_batches"]
                            with self.assertRaisesRegex(ValueError, "extra/missing|candidate receipt"):
                                verifier.replay("stub", root, 0, ledger)
                        else:
                            self.assertNotIn("partial_header_batches", ledger)
                            if completed == 3:
                                with self.assertRaisesRegex(ValueError, "partial header"):
                                    verifier.replay("stub", root, 0, dict(ledger, partial_header_batches=[ids[3]]))

    def test_native_bincode_batch_and_payload_identity(self):
        payload=cohort.application_payload(2,17,472);raw=encoded([payload]);digest=hashlib.sha512(raw).digest()[:32].hex()
        self.assertEqual(cohort.decode_batch(raw,digest),[payload])
        self.assertEqual(cohort.request_identity(payload)[:3],(2,17,472))

    def test_content_corruption_and_native_digest_mismatch_rejected(self):
        payload=cohort.application_payload(2,17,8);raw=encoded([payload])
        with self.assertRaises(ValueError):cohort.decode_batch(raw,'00'*32)
        with self.assertRaises(ValueError):cohort.request_identity(payload[:-1]+b'\xff')

    def test_malformed_batch_lengths_and_trailing_bytes_rejected(self):
        for raw in (struct.pack('<IQ',0,2),struct.pack('<IQQ',0,1,100),encoded([])+b'extra'):
            digest=hashlib.sha512(raw).digest()[:32].hex()
            with self.assertRaises(ValueError):cohort.decode_batch(raw,digest)

    def test_exact_digest_prefix_mismatch_rejected(self):
        rows={i:{'outputs':[{'output_index':0,'request_id':'id','exact_batch_id':'batch'+str(i)}]} for i in range(2)}
        with self.assertRaises(RuntimeError):runner.prefix_agreement(rows,[0,1])

    def test_zero_output_prefix_is_valid(self):
        self.assertEqual(runner.prefix_agreement({0:{'outputs':[]},1:{'outputs':[]}},[0,1])['common_prefix_length'],0)

    def test_stalled_replica_does_not_hide_longer_prefix_conflict(self):
        def row(identity):return {'output_index':0,'request_id':identity,'exact_batch_id':'batch'}
        ledgers={0:{'outputs':[]},1:{'outputs':[row('one')]},2:{'outputs':[row('two')]}}
        with self.assertRaises(RuntimeError):runner.prefix_agreement(ledgers,[0,1,2])

    def test_saved_native_upcall_fixture_really_disagrees(self):
        path=Path(__file__).resolve().parents[2]/'benchmark/fixtures/autobahn-raw-output-order-2026-10-19.json'
        fixture=json.loads(path.read_text())
        ledgers={int(k):{'outputs':v} for k,v in fixture['first_outputs'].items()}
        with self.assertRaises(RuntimeError):runner.prefix_agreement(ledgers,[0,1,2,3])

    def test_completed_slot_zipper_is_deterministic_and_parent_ordered(self):
        rows=[{'height':2,'author':'a','header_id':'a2','parent_id':'a1'},
              {'height':1,'author':'b','header_id':'b1','parent_id':'gen-b'},
              {'height':1,'author':'a','header_id':'a1','parent_id':'gen-a'}]
        self.assertEqual(cohort.canonical_slot(rows,{}),cohort.canonical_slot(list(reversed(rows)),{}))
        self.assertEqual([r['header_id'] for r in cohort.canonical_slot(rows,{})],['a1','b1','a2'])
        with self.assertRaises(ValueError):cohort.canonical_slot([rows[0]],{})
        with self.assertRaises(ValueError):cohort.canonical_slot([dict(rows[0],parent_id='fork')],{'a':rows[2]})

    def test_missing_first_payload_blocks_later_available_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'primary').mkdir();(root/'worker-0').mkdir()
            payload=cohort.application_payload(1,0,8);raw=encoded([payload]);digest=hashlib.sha512(raw).digest()[:32].hex()
            (root/'worker-0'/f'batch-{digest}.bin').write_bytes(raw)
            (root/'worker-0'/'available.jsonl').write_text(json.dumps({'digest':digest,'available_us':0})+'\n')
            (root/'primary'/'slots.jsonl').write_text('\n'.join(json.dumps(row) for row in [
                {'event':'header','slot':1,'height':1,'author':'a','header_id':'first','batches':['missing'],'ordered_us':0},
                {'event':'header','slot':1,'height':2,'author':'a','header_id':'second','parent_id':'first','batches':[digest],'ordered_us':0}, {'event':'complete','slot':1,'ordered_us':0}])+'\n')
            args=SimpleNamespace(origin=0,rate=0,useful_bytes=8,epoch_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC),warmup_us=0,duration_us=20000,drain_us=0,workers=1,address='127.0.0.1:1',observer_dir=root,output=root/'ledger.json')
            ledger=cohort.collect(args)
            self.assertEqual(ledger['outputs'],[])
            self.assertEqual(ledger['payload_blocked_headers'],2)
            self.assertEqual(ledger['contiguous_headers_materialized'],0)

if __name__=='__main__':unittest.main()
