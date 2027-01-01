"""Format and reversibility probes independent of the transfer coordinator."""
from io import BytesIO
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import cohort_store
import evidence_dedup
import evidence_native as codec
import runtime_evidence


def compact(value):
    return json.dumps(value, separators=(',', ':')).encode()


def wal(tag, content):
    return struct.pack('<QII', zlib.crc32(content), len(content) + 16, tag) + content


class NativeEvidence(unittest.TestCase):
    def split(self, protocol, name, raw):
        self.assertTrue(codec.handles(protocol, name))
        recovered = bytearray()
        objects = []
        for part in codec.parts(protocol, name, BytesIO(raw)):
            if isinstance(part, bytes):
                data = part
            else:
                normalized, overlay, plan = part
                self.assertIsNone(plan)
                self.assertTrue(normalized)
                self.assertLessEqual(len(overlay) + len(normalized), 8 * 1024**2)
                data = codec.restore(normalized, overlay)
                objects.append(normalized)
            self.assertGreater(len(data), 0)
            self.assertLessEqual(len(data), 8 * 1024**2)
            recovered.extend(data)
        self.assertEqual(recovered, raw)
        return objects

    def test_delugi_live_outputs_and_batches_from_different_observers(self):
        def page(i, name):
            entries = [dict(exact_batch_id=list(range(32)), output_index=j,
                            materialized_us=10000 + j + i, post_handler_published_us=10100 + j + i)
                       for j in range(1024)]
            for j, record in enumerate(entries):
                if name == 'outputs':
                    record.update(id=list(range(32)), sequence=j, origin=2,
                                  useful_bytes=25, state_hash=list(reversed(range(32))))
                else:
                    record.update(producer=2, height=j + 1, payload_bytes=8192)
            encoded = cohort_store._encode_page(dict(replica=i, entries=entries, total=1024+i,
                                                      next_offset=1024 if i else None, elapsed_us=20000+i,
                                                      manifest=dict(origin=i, planned_count=1024)))
            path = f'local-cohorts/replica-{i}/{name}-00000000.json'
            return self.split('delugi', path, encoded)
        for name in ('outputs', 'batches'):
            left = page(0, name)
            self.assertEqual(len(left), 1)
            self.assertEqual(left, page(1, name))
            self.assertNotIn(b'manifest', left[0])
        self.assertFalse(codec.handles('delugi', 'local-cohorts/replica-0/requests-00000000.json'))

    def test_simpleit_header_and_signed_rows_preserve_observer_credit(self):
        def observer(i):
            row = dict(ordinal=0, round=52, header='11'*32,
                       native_header_bincode_hex='cafe'*1500, materialized_us=99+i,
                       transactions=[dict(origin=1, sequence=8, request_id='ab'*32,
                                          first_seen=bool(i), own_credit=bool(i))])
            name = f'fixture/observer-{i}/output.jsonl'
            return self.split('simpleit-mempool', name, compact(row)+b'\n')
        left = observer(0)
        self.assertEqual(left, observer(1))
        self.assertIn(b'cafe'*1500, left[0])

    def test_autobahn_byte_batch_reused_and_partial_output_prefix(self):
        raw = struct.pack('<IQQ', 0, 1, 25) + b'a'*25
        for protocol in ('autobahn', 'autobahn-blips'):
            p = 'observer/worker-0/batch-'+'ab'*32+'.bin'
            self.assertEqual(self.split(protocol, p, raw), [raw])
        def spool(clock, count):
            records = [compact(dict(request_id=f'1:{j}:abcd', origin=1, sequence=j, useful_bytes=25,
                                    output_index=j, exact_batch_id='e3'*32, materialized_us=clock+j))
                       for j in range(count)]
            return self.split('autobahn', 'observer/outputs.spool', b','.join(records))
        a = spool(2309, 1025)
        b = spool(99111, 1024)
        self.assertEqual(len(a), 3)
        self.assertEqual(a[:2], b)

    def test_moonshot_immutable_block_and_ids_with_different_proofs_and_clocks(self):
        def observer(i):
            block = dict(view=3, height=1, parent_id=[0]*32, proposer=2,
                         transactions=[list(range(251))]*250, id=[1]*32)
            record = dict(ordinal=0, block_id='01'*32, block=block,
                          raw_block_bincode_hex='33'*100, proof=dict(voter=i), raw_proof_bincode_hex='0'+str(i))
            body = dict(schema='commit-moonshot-evidence-v1', observer=i, committed_blocks=[record])
            row = dict(run_id='a', ordinal=0, view=3, block_id='01'*32, request_ids=['a'*64,'b'*64],
                       observed_us=900+i, commit_us=800+i)
            out = {}
            for name, data in [('output.jsonl', row), ('evidence.json', body)]:
                path = f'observer-{i}/'+name
                out[name] = self.split('commit-moonshot', path, compact(data)+b'\n')
            return out
        with patch.object(codec, '_PIECE', 16384):
            a = observer(0)
            b = observer(1)
        self.assertEqual(a, b)
        self.assertIn(b'a'*64, b''.join(a['output.jsonl']))
        self.assertIn(b'33'*100, b''.join(a['evidence.json']))

    def test_moonshot_threshold_lane_header_independent_of_certificate_presence(self):
        tx = b'data'*40
        header = (struct.pack('<IQ', 3, 47) + bytes(64) + struct.pack('<QQ', 1, len(tx)) + tx
                  + struct.pack('<Q', 64) + b's'*64)
        weak = b'\x01'+b'w'*96
        strong = b'\x02'+b's'*96
        for cert in [weak+b'\0', weak+b'\1'+strong]:
            stream = struct.pack('<Q', 2) + (header+cert)*2
            self.assertEqual(self.split('commit-moonshot', 'observer-0/lanes.bin', stream), [header]*2)

    def test_mysticeti_local_and_peer_wal_and_interleaved_stages(self):
        path = 'fixture/genesis/storage-7/wal'
        block = b'Native block contents'
        local = wal(3, struct.pack('<Q', 17) + block)
        peer = wal(1, block)
        with patch.object(codec, '_MAP', 48):
            objects = self.split('mysticeti-c', path, local + bytes(48-len(local)) + peer)
            self.assertEqual(objects, [block, block])
        def cohort(observer):
            events = []
            for j in range(520):
                if j % 2 == observer:
                    events.append(dict(event='admitted', request_id='0:0:e7', elapsed_us=100+j))
                events.append(dict(event='materialized', request_id=f'1:{j}:bb', origin=1, sequence=j,
                                   useful_bytes=25, exact_batch_id='ff'*32, output_index=j,
                                   origin_eligible=True if observer else None, elapsed_us=j+observer))
            return self.split('mysticeti-c', 'cohort.jsonl', b''.join(compact(r)+b'\n' for r in events))
        left = cohort(0)
        self.assertEqual(len(left), 2)
        self.assertEqual(left, cohort(1))

    def test_native_page_preserves_cursor_and_manifest(self):
        def page(i):
            raw = compact(dict(replica=i, total=2+i, entries=[dict(output_index=0, request_id='ab',
                              materialized_us=6+i)], next_offset=i, manifest=dict(hash=str(i))))
            return self.split('simpleit-mempool', f'cohorts/replica-{i}/outputs-00000000.json', raw)
        self.assertEqual(page(1), page(2))

    def test_fallback_tails_and_split_tokens_do_not_change_bytes(self):
        with patch.object(codec, '_PIECE', 48):
            for count in range(96):
                raw = b'p'*count + b'"request_ids":[' + b'b'*79 + b']' + b'z'*count
                self.assertEqual(self.split('commit-moonshot', 'observer-1/output.jsonl', raw),
                                 [b'b'*48, b'b'*31])
                for protocol, name in [
                    ('mysticeti-c', 'fixture/genesis/storage-0/wal'),
                    ('mysticeti-c', 'cohort.jsonl'),
                    ('commit-moonshot', 'observer-1/lanes.bin'),
                    ('autobahn', 'observer/outputs.spool'),
                    ('simpleit-mempool', 'fixture/observer-2/output.jsonl'),
                ]:
                    self.split(protocol, name, b'\xff'*count)
                    self.split(protocol, name, b'\0'*count)

    def test_overlay_rejects_invalid_insertions(self):
        for invalid in (b'?', struct.pack('<II', 0, 0), struct.pack('<II', 0, 50)+b'ab',
                        struct.pack('<II', 0xFFFFFFFF, 2)+b'ab'):
            with self.assertRaises(ValueError):
                codec.restore(b'abcd', invalid)


class FixtureHost:
    """A loopback transport using the same inventory, fetch and framing as SSH."""
    def __init__(self, root, protocol, i, files):
        self.root, self.protocol, self.i = root, protocol, i
        self.files = files
        self.metadata = dict(nonce='a'*32, replica=i)
        for name, data in files.items():
            (root/name).parent.mkdir(parents=True, exist_ok=True)
            (root/name).write_bytes(data)

    def command(self, command, *, input, stdout, **options):
        evidence_dedup.send(json.loads(input), self.root, self.files, stdout, self.metadata,
                            self.protocol, self.i)

    def reference(self):
        out = BytesIO()
        with gzip.GzipFile(fileobj=out, mode='wb', compresslevel=1, mtime=0) as writer:
            runtime_evidence.pack(self.root, self.files, writer, self.metadata)
        return len(out.getvalue())


class ControllerRoundtrip(unittest.TestCase):
    def fixtures(self, i):
        # Distinct identities make the compressed size comparison meaningful.
        ids = [hashlib.sha256(str(j).encode()).hexdigest() for j in range(512)]
        txs = [bytes.fromhex(key)[:25] for key in ids]
        payload = b''.join(struct.pack('<Q', len(tx)) + tx for tx in txs)
        at = 1597 + i * 300
        entries = [dict(id=list(bytes.fromhex(key)), origin=0, sequence=j, output_index=j,
                        materialized_us=at, post_handler_published_us=at+12, useful_bytes=25,
                        exact_batch_id=[1]*32, state_hash=[2]*32) for j,key in enumerate(ids)]
        yield 'delugi', {f'local-cohorts/replica-{i}/outputs-00000000.json': cohort_store._encode_page(
            dict(replica=i, entries=entries, total=len(ids), next_offset=None,
                 elapsed_us=at + 180, manifest=dict(origin=i)))}
        batch = struct.pack('<IQ', 0, len(txs)) + payload
        digest = hashlib.sha512(batch).hexdigest()[:64]
        yield 'autobahn', {
            f'observer/worker-0/batch-{digest}.bin': batch,
            'observer/outputs.spool': b','.join(compact(dict(
                request_id=f'0:{j}:{key}', origin=0, sequence=j, useful_bytes=25,
                output_index=j, exact_batch_id=digest, materialized_us=at)) for j,key in enumerate(ids))}
        # Replica 3's header is a distinct byte variant of the same logical
        # position. A provider must actually supply the second variant.
        header = payload + (b'X' if i == 3 else b'Y')
        yield 'simpleit-mempool', {f'fixture/observer-{i}/output.jsonl': compact(dict(
            ordinal=0, round=1, header='11'*32, native_header_bincode_hex=header.hex(),
            materialized_us=at, transactions=[dict(origin=0, sequence=j, first_seen=True,
                own_credit=i == 0, request_id=key) for j,key in enumerate(ids)])) + b'\n'}
        lane = (struct.pack('<QIQ', 1, 0, 1) + bytes(64) + struct.pack('<Q', len(txs))
                + payload + struct.pack('<Q', 64) + b's'*64 + b'\x01' + b'w'*96 + b'\0')
        yield 'commit-moonshot', {
            f'observer-{i}/lanes.bin': lane,
            f'observer-{i}/output.jsonl': compact(dict(run_id='a', ordinal=0, view=1,
                block_id='ff'*32, request_ids=ids, observed_us=at, commit_us=at-11)) + b'\n'}
        yield 'mysticeti-c', {
            f'fixture/genesis/storage-{i}/wal': wal(1, payload) if i else wal(3, bytes(8)+payload),
            'cohort.jsonl': b''.join(compact(dict(event='materialized', request_id=f'0:{j}:{key}',
                origin=0, sequence=j, useful_bytes=25, exact_batch_id=digest, output_index=j,
                origin_eligible=True if i == 0 else None, elapsed_us=at+j)) + b'\n' for j,key in enumerate(ids))}

    def test_select_fetch_replay_all_five_formats(self):
        hosts = [dict(self.fixtures(i)) for i in range(4)]
        for protocol in hosts[0]:
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                members = [FixtureHost(root/str(i), protocol, i, h[protocol]) for i,h in enumerate(hosts)]
                before = sum(member.reference() for member in members)
                receipts = evidence_dedup.collect(root, protocol, {
                    i:(member, [], {}, 60) for i,member in enumerate(members)})
                self.assertLess(sum(r['inventory_bytes']+r['archive_bytes'] for r in receipts.values()), before)
                self.assertLess(sum(r['supplied'] for r in receipts.values()),
                                sum(r['references'] for r in receipts.values()))
                if protocol == 'simpleit-mempool':
                    self.assertEqual(sum(r['supplied'] for r in receipts.values()), 2)
                with evidence_dedup.replay(root, receipts) as archive:
                    for i, member in enumerate(members):
                        dest = root / f'replay-{i}'
                        dest.mkdir()
                        archive.extract(i, dest, member.metadata)
                        for name,data in member.files.items():
                            self.assertEqual((dest/name).read_bytes(), data)

    def test_signed_mysticeti_unequal_prefix_and_plot_inputs(self):
        # Reuse the real Ed25519 WAL fixture with warmup, a duplicate and
        # different frozen prefix lengths. Re-run native verification against
        # the restored files, then compare the exact campaign plot inputs.
        import mysticeti_evidence_test
        import remote_native
        import replica_evidence
        import sweep_results

        fixture = mysticeti_evidence_test.MysticetiEvidenceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        original, ceremony, reports = fixture.prepare()
        original = fixture.reduce(original, ceremony, reports)
        members = []
        for i in (0, 1):
            host = fixture.base / str(i)
            names = list(runtime_evidence.selected_files(host))
            names.extend(['fixture/genesis/committee.yaml', f'fixture/genesis/storage-{i}/wal'])
            member = FixtureHost(fixture.base/f'frozen-{i}', 'mysticeti', i,
                                 {name: (host/name).read_bytes() for name in names})
            member.metadata.update(nonce='trial', plan_sha256='a'*64)
            members.append(member)
        receipts = evidence_dedup.collect(fixture.base, 'mysticeti', {
            i: (member, [], {}, 60) for i, member in enumerate(members)})
        self.assertLess(sum(r['supplied'] for r in receipts.values()),
                        sum(r['references'] for r in receipts.values()))
        replay = dict(hosts={}, adaptive_drain=dict(ready=[0, 1], release_sent=[0, 1]))
        reports = []
        with evidence_dedup.replay(fixture.base, receipts) as archive:
            for i, member in enumerate(members):
                root = fixture.base/f'restored-{i}'
                root.mkdir()
                archive.extract(i, root, member.metadata)
                state = dict(status='completed', replica=i,
                             native_output=remote_native.proofs.verify_mysticeti(root, i, fixture.cfg))
                req = dict(protocol='mysticeti', settings=fixture.cfg, host=dict(replica=i),
                           nonce='trial', plan_sha256='a'*64)
                reports.append(replica_evidence.native_report(root, req, state))
                replay['hosts'][i] = dict(result=state)
        replay = fixture.reduce(replay, ceremony, reports)
        self.assertEqual(original, replay)
        row = dict(protocol='mysticeti-c', rate=2, nodes=2, duration_s=1)
        self.assertEqual(sweep_results.metrics(original, row), sweep_results.metrics(replay, row))


if __name__ == '__main__':
    unittest.main()
