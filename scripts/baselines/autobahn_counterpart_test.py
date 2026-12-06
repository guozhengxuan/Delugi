"""Targeted regressions for the in-tree Autobahn output verifier."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("autobahn_verified_output",ROOT/"core/autobahn/src/verify_output.py")
verifier=importlib.util.module_from_spec(spec);spec.loader.exec_module(verifier)

class NativeProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        worker=self.root/"observer-0/worker-0";worker.mkdir(parents=True)
        tx=bytes([1])+bytes(7)+b"DLGCOH01"+struct.pack("<QQQ",0,0,2)+bytes([0,1])
        self.raw=struct.pack("<IQQ",0,1,len(tx))+tx
        batch=hashlib.sha512(self.raw).digest()[:32].hex()
        self.path=worker/f"batch-{batch}.bin"
        self.path.write_bytes(self.raw)
        rid="0:0:"+hashlib.blake2b(tx[8:]).digest()[:32].hex()
        row=json.dumps([0,rid,batch],separators=(",",":")).encode()
        order=hashlib.sha256(struct.pack("<Q",len(row))+row).hexdigest()
        self.native=f"H 1 1 alice h1 genesis {batch}\nS 1 1 fast 0,1,2,3\n"
        self.ledger={"requests":[],"cohort_observer":"full","native_ordered_headers":[{"slot":1,"height":1,"author":"alice","header_id":"h1","parent_id":"genesis","batches":[batch]}],"contiguous_headers_materialized":1,"payload_blocked_headers":0,
                     "outputs":[{"output_index":0,"origin":0,"sequence":0,"useful_bytes":2,"request_id":rid,"exact_batch_id":batch}],
                     "compact_receipt":{"useful_bytes":2,"output_sha256":order,"output_count":1,"batch_checkpoints":[{"exact_batch_id":batch,"payload_bytes":len(tx),"output_count":1,"output_sha256":order}]}}
    def replay(self):
        with patch.object(verifier.subprocess,"run",return_value=SimpleNamespace(stdout=self.native)):
            return verifier.replay("test-only-stub",self.root,0,self.ledger)
    def test_exact_order_and_native_batch(self):
        self.assertEqual(self.replay()[0]["transactions"],1)
    def test_changed_worker_payload(self):
        self.path.write_bytes(self.raw[:-1]+b"x")
        with self.assertRaisesRegex(ValueError,"digest"):self.replay()
    def test_swapped_output(self):
        self.ledger["outputs"][0]["request_id"]="other"
        with self.assertRaisesRegex(ValueError,"ordinal or content"):self.replay()
    def test_observer_header_outside_native_commit(self):
        self.ledger["native_ordered_headers"][0]["header_id"]="different"
        with self.assertRaisesRegex(ValueError,"native slot projection"):self.replay()

if __name__ == "__main__":
    unittest.main()
