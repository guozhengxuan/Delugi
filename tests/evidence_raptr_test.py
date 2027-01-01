"""Raptr byte-level replay fixtures follow JournalBatch and JournalTransaction."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import evidence_raptr as codec


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode()


def planned(index):
    payload = bytes([index]) * 305
    return dict(native_transaction_bcs_hex=payload.hex(), request_id=hashlib.sha256(payload).hexdigest(),
                sequence=index, useful_bytes=25)


def tx(index, *, credit=False, origin=1, first=True):
    record = planned(index)
    return dict(eligible=True, first_seen=first,
                native_transaction_bcs_hex=record['native_transaction_bcs_hex'], origin=origin,
                own_credit=credit, request_id=record['request_id'], sequence=index)


def batch(*entries):
    return dict(first_occurrence=True, key={'nonce': 42}, native_info_bcs_hex='ab' * 100,
                transactions=entries)


def section(batches):
    return encode(dict(schema=1, ordinal=3, event=4, append_us=98, block={'round': 7},
                       section={'kind': 'proofs'}, batches=batches, journal_constructed_us=105)) + b'\n'


class RaptrEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.plan = Path(tmp.name) / 'planned.jsonl'
        self.plan.write_bytes(b''.join(encode(planned(i)) + b'\n' for i in range(20)))

    def check(self, contents, replica=1):
        restored = bytearray()
        objects = []
        with codec.PlanExpander(self.plan, replica) as index:
            for piece in codec.parts(io.BytesIO(contents), self.plan, replica):
                if isinstance(piece, bytes):
                    self.assertTrue(0 < len(piece) <= codec._MAX)
                    restored.extend(piece)
                    continue
                body, overlay, compact = piece
                self.assertLessEqual(len(body), codec._MAX)
                if compact is not None:
                    self.assertLess(len(compact), len(body))
                    self.assertEqual(index.expand(compact), body)
                restored.extend(codec.restore(body, overlay))
                objects.append(piece)
        self.assertEqual(restored, contents)
        return objects

    def test_shared_payload_distinct_credit_and_preserved_observations(self):
        def row(reported):
            return batch(*(tx(i, credit=i in reported) for i in range(19)))
        originals = [row(range(19)), row({1, 7, 8, 9, 18}), row(set())]
        entries = self.check(section(originals) + section([]) + section([originals[0]]))
        self.assertEqual(len(entries), 4)
        self.assertEqual(len({b for b, _, _ in entries}), 1)
        self.assertEqual(len({mask for _, mask, _ in entries}), 3)
        self.assertTrue(all(ref is not None for _, _, ref in entries))
        remote, = self.check(section([originals[2]]), replica=2)
        self.assertEqual(remote[0], entries[0][0])
        self.assertIsNone(remote[2])
        self.assertEqual(codec.expand(entries[0][2], self.plan, 1), remote[0])
        with self.assertRaises(ValueError):
            codec.expand(entries[0][2], self.plan, 2)
        self.assertNotEqual(codec.restore(remote[0], entries[0][1]), encode(originals[2]))

    def test_nonmonotone_repeated_sequences_keep_first_seen_and_first_occurrence(self):
        a = batch(tx(18), tx(2), tx(18, first=False))
        b = batch(tx(18), tx(2), tx(18))
        c = dict(a, first_occurrence=False)
        entries = self.check(section([a, b, c]))
        self.assertEqual(len({body for body, _, _ in entries}), 3)
        self.assertTrue(all(ref for _, _, ref in entries))

    def test_literal_fallback_for_unavailable_or_noncanonical_transactions(self):
        cases = [dict(tx(0), native_transaction_bcs_hex='ab' * 305),
                 dict(tx(0), request_id='0' * 64),
                 dict(tx(0), eligible=False, origin=None, sequence=None),
                 tx(1, origin=0), tx(42), dict(reversed(list(tx(3).items())))]
        objects = self.check(section([batch(tx(2), entry) for entry in cases]))
        self.assertEqual(len(objects), len(cases))
        self.assertTrue(all(ref is None for _, _, ref in objects))
        self.plan.write_bytes(b'{"sequence":1}\n')
        self.assertIsNone(self.check(section([batch(tx(0))]))[0][2])

    def test_invalid_refs_credit_masks_and_missing_rows_rejected(self):
        body, bits, ref = self.check(section([batch(tx(0, credit=True), tx(1))]))[0]
        for invalid in [b'', ref[:-1], b'bad' + ref[3:], ref[:3] + struct.pack('<I', codec._MAX + 1) + ref[7:],
                        ref[:3] + struct.pack('<I', len(body) - 1) + ref[7:],
                        ref[:7] + b'\xff' * 4 + ref[11:], ref[:-4] + b'\xff' * 4]:
            with self.assertRaises(ValueError):
                codec.expand(invalid, self.plan, 1)
        for invalid in [bits[:-1], bits + b'\x00', b'+\x80', b'not a mask']:
            with self.assertRaises(ValueError):
                codec.restore(body, invalid)
        self.plan.write_bytes(b'')
        with self.assertRaises(ValueError):
            codec.expand(ref, self.plan, 1)

    def test_no_plan_symlink_followed(self):
        ref = self.check(section([batch(tx(0))]))[0][2]
        path = self.plan.with_name('linked')
        path.symlink_to(self.plan)
        with self.assertRaises((OSError, ValueError)):
            codec.expand(ref, path, 1)

    def test_bounds_preserve_large_literal_sections_and_unfamiliar_formats(self):
        with patch.object(codec, '_MAX', 2048):
            # No object or literal may exceed the envelope, even when credit
            # normalization would grow the encoded span.
            jumbo = batch(*(tx(0) for _ in range(10)))
            small = batch(tx(0, credit=True))
            self.assertEqual(len(self.check(section([jumbo, small, jumbo]))), 1)
            self.assertEqual(self.check(b'junk' * 1024 + b'{"first_occurrence":false'), [])
            self.assertEqual(self.check(b''), [])
        with patch.object(codec, '_MAX', len(encode(small))):
            self.assertEqual(self.check(section([small])), [])


if __name__ == '__main__':
    unittest.main()
