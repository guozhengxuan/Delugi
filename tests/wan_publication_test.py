"""Offline publication lifecycle, independent evidence replay and local time joins."""
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import common_capture
import common_cloud_worker as worker
import common_sustained_remote as remote
import native_capture
import remote_worker
from robustness import wan_delay, wan_metrics, wan_publication as publication


def plan(kind="delay", **kw):
    return dict(dict(kind=kind, control=False, sender=0, early_peer=1, seed=91,
                     delay_ms=8000 if kind=="delay" else 0, start_s=5, end_s=14), **kw)


def ledgers(folder, protocol, i, p):
    """Write the original-copy and release records a guest would produce."""
    with (folder/f"replica-{i}.csv").open("x") as f:
        print("elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target", file=f)
        for seq in range(100):
            peer = (i+1+seq%3)%4
            marked = int(i==0 and seq<3)
            held = p["delay_ms"]*1000 if marked and peer!=1 and not p["control"] else 0
            drop = int(i==0 and seq==10 and p["kind"]=="loss" and not p["control"])
            print(f"5000000,{seq},{peer},{publication.KINDS[protocol]},101,{drop},{1+seq//3}-abc,1,{held},{marked}",file=f)
    with (folder/f"release-{i}.csv").open("x") as f:
        print("elapsed_us,peer,key",file=f)
        if not i and p["delay_ms"] and not p["control"]:
            for j in (2,3):
                print(f"13000003,{j},1-abc",file=f)


class Publication(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name).resolve()
        self.nonce = uuid.uuid4().hex

    def test_replay_control_and_faults(self):
        for proto in ("delugi","raptr"):
            for kind in ("delay","loss"):
                for control in (False,True):
                    with self.subTest(proto=proto, kind=kind, control=control):
                        p = plan(kind,control=control)
                        folder = self.root/f"{proto}-{kind}-{control}"
                        publication.stage(folder,p,0,4,proto)
                        for i in range(4):
                            ledgers(folder,proto,i,p)
                        r = publication.verify(folder,p,4,proto)
                        self.assertEqual((r["released"],r["dropped"]),
                            (0,0) if control else ((2,0) if kind=="delay" else (0,1)))
                        self.assertEqual(json.loads(json.dumps(r)),r)
                        with self.assertRaises(ValueError):
                            publication.verify(folder,dict(p,seed=88),4,proto)
                        if kind=="delay" and not control:
                            path = folder/"release-0.csv"
                            path.write_text(path.read_text().replace("13000003","12999999"))
                        else:
                            path = folder/"replica-0.csv"
                            old = int(kind=="loss" and not control)
                            path.write_text(path.read_text().replace(f",101,{old},4-abc,",f",101,{1-old},4-abc,"))
                        with self.assertRaises(ValueError):
                            publication.verify(folder,p,4,proto)

    def test_scope(self):
        arm = dict(nodes=4, protocol="raptr", case="healthy", effective=dict(
            duration=dict(measure_s=30, drain_s=15), publication_test=plan()))
        self.assertEqual(remote._publication(arm,False),plan())
        for candidate, deferred in ((arm,True),(dict(arm,case="missing-data"),False)):
            with self.assertRaises(ValueError):
                remote._publication(candidate,deferred)
        for p in (plan(sender=1),plan(control=1),plan(end_s=22),plan("loss",delay_ms=1)):
            with self.assertRaises(ValueError):
                publication.validate(p,4,"raptr",30_000_000)
        with self.assertRaises(ValueError):
            publication.validate(plan(),4,"mysticeti-c")
        with patch.dict(os.environ,{publication.ENV:"other","DELUGI_LOCAL_OMISSION_DIR":"other"}):
            for env in (remote_worker.validator_environment({}),worker._validator_environment(self.root,{})):
                self.assertFalse({publication.ENV,"DELUGI_LOCAL_OMISSION_DIR"} & set(env))

    def test_delugi_run_and_filtered_capture(self):
        root = Path("/tmp/delugi-evaluation-"+self.nonce)
        root.mkdir(mode=0o700)
        self.addCleanup(worker.shutil.rmtree,root)
        folder = root/"publication"
        publication.stage(folder,plan(),0,4,"delugi")
        ledgers(folder,"delugi",0,plan())
        (folder/"unrelated").write_text("never export")
        req = dict(nonce=self.nonce,directory=str(root),arguments=["--config",str(root/"config.json"),"--id","0"],
                   publication_schedule_sha256=worker.digest(folder/"schedule.txt"))
        worker.write(root/"run.json",req)
        worker.write(root/"config.json",{})
        worker.write(root/"process.json",dict(nonce=self.nonce,exit_code=0))
        self.assertEqual(remote_worker.validator_environment(req)[publication.ENV],str(folder))
        metadata = dict(protocol="delugi",nonce=self.nonce,replica=0,
                        publication_schedule_sha256=req["publication_schedule_sha256"])
        def send(_command, *, input, stdout, **_):
            common_capture.send(json.loads(input),stdout)
        receipt = native_capture.download(self.root,0,SimpleNamespace(command=send),[],metadata,10)
        with native_capture.extracted(self.root,0,receipt,metadata) as (received,_):
            self.assertEqual({f.name for f in received.iterdir()}, {"schedule.txt",*publication.names(0)})
        with self.assertRaises(ValueError):
            common_capture.send(dict(metadata,replica=1),io.BytesIO())
        with self.assertRaises(ValueError):
            remote_worker.validator_environment(dict(req,publication_schedule_sha256="f"*64))

    def test_raptr_prepare_export_collect(self):
        artifact = self.root/"artifact"
        artifact.mkdir()
        (artifact/"node").write_text("test fixture")
        digest = worker.digest(artifact/"node")
        worker.write(artifact/"manifest.json",dict(format="delugi-common-artifact-v1",
            protocols=["delugi","raptr"],profile="release",binary_sha256=digest))
        for i in range(4):
            guest = self.root/f"guest-{i}"
            config = remote.raptr.make_config(guest,addresses=[f"10.0.0.{k}:9000" for k in range(1,5)])
            config.update(deployment_profile=worker.raptr_private_profile(4),key_directory=str(guest/"keys"))
            raw = json.dumps(config)
            req = dict(protocol="raptr",replica=i,nonce=self.nonce,artifact=str(artifact),
                       binary_sha256=digest,evaluation_profile=worker.COMPACT,timeout_seconds=600,
                       keys_hex={name:"01" for name in (f"key-{i}.json","committee.json","genesis-ledger.bcs")},
                       config_text=raw,configuration_sha256=hashlib.sha256(raw.encode()).hexdigest(),
                       publication_test=plan())
            with patch.object(worker,"root_for",return_value=guest):
                worker.prepare(req)
                saved = worker.read(guest/"request.json")
                self.assertNotIn("keys_hex",saved)
                self.assertEqual(worker._validator_environment(guest,saved)[publication.ENV],str(guest/"publication"))
                ledgers(guest/"publication","raptr",i,plan())
                worker.write(guest/"resource-summary.json",dict(cleanup_confirmed=True,status="completed"))
                stream = io.BytesIO()
                with patch.object(worker.sys,"stdout",SimpleNamespace(buffer=stream)):
                    worker.export(dict(nonce=self.nonce,compression="gzip"))
            dest = self.root/f"host-{i}"/"files"
            dest.mkdir(parents=True)
            with gzip.GzipFile(fileobj=io.BytesIO(stream.getvalue())) as gz:
                worker.runtime_evidence.unpack(gz,dest,expected_metadata=dict(nonce=self.nonce,
                                                    format="common-sustained-evidence-v1"))
            self.assertFalse((dest/"keys").exists())
        self.assertEqual(remote._raptr_publications(self.root,plan(),4,self.nonce)["released"],2)

    def test_trace_joins_separate_observers(self):
        events = [dict(event="input_membership",round=1,detail=dict(target_heights=[2,3,4,0],
            frontier_heights=[0,3,3,0],pool=[dict(heights=[h,3,4,0]) for h in (2,3,1)])),
            dict(event="ordering_outbox",round=1,detail=dict(kind="PROPOSE",signer=0),at_us=13)]
        rows = []
        self.assertEqual(list(wan_delay.observe_frontiers(events,0,10,rows)),events)
        r = wan_delay._delugi(dict(publication_evidence={"target_key":"2-abc"},
                              publication_inputs=[rows,[],[],[]]),plan(),4)
        self.assertEqual(r["first_including_round"],1)
        self.assertEqual(r["proposals"][0]["supporters"],2)
        self.assertEqual(r["proposals"][0]["other_advances"],1)
        events = [dict(event="qc_vote_received",peer=i,prefix=v) for i,v in [(0,1),(0,2),(1,1)]]
        events += [dict(event="cc_vote_sent",prefix=1),dict(event="qc_vote_received",peer=2,prefix=2),
                   dict(event="committed",at_us=111,include_proofs=True,from_prefix=0,to_prefix=1)]
        self.assertIsNone(wan_delay._local_prefix(events,1,4)["extension_us"])
        events.append(dict(event="committed",at_us=173,include_proofs=False,from_prefix=1,to_prefix=2))
        local = wan_delay._local_prefix(events,1,4)
        self.assertEqual(local["extension_us"],62)
        self.assertEqual(local["first_cc_vote"],dict(prefix=1,received=2,supporting=1))

    def test_time_bins_include_misses_and_obey_drain(self):
        resolved = dict(nodes=4,protocol="raptr",effective=dict(publication_test=plan("loss"),
            duration=dict(measure_s=30,drain_s=15)),allocation=dict(counts=[2,1,1,1],total_requests=5))
        result = dict(publication_evidence={"target_key":"1-abc"})
        rows = [(0,500000,1001000),(0,None,None),(1,1,45000000),(2,0,44),(3,2,None)]
        with patch.object(wan_metrics,"raptr_origins",return_value=rows):
            result["publication_metrics"] = wan_metrics.export(self.root,resolved,result)
        wan_metrics.verify(self.root,resolved,result)
        folder = self.root/"publication-metrics"
        with (folder/"windows.csv").open() as f:
            bins = list(csv.DictReader(f))
        self.assertEqual((bins[0]["p50_completed_ms"],bins[0]["output_tx"],bins[3]["output_tx"]),
                         ("501.0","0","1"))
        self.assertEqual(bins[2]["unfinished_admissions"],"2")
        self.assertEqual(result["publication_metrics"]["unfinished"],3)
        (folder/"windows.csv").write_text("broken")
        with self.assertRaises(ValueError):
            wan_metrics.verify(self.root,resolved,result)
