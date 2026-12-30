"""Exercise the Mysticeti-C WAN launch and evidence paths without opening sockets."""
import gzip
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import remote_native as native
from robustness import wan_metrics
from robustness import wan_publication as pub
from robustness.wan_mysticeti import mysticeti_origins


class PublicationWAN(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.plan = dict(kind="loss", control=False, sender=0, early_peer=1,
                         delay_ms=0, start_s=15, end_s=35, seed=91)
        self.options = dict(population_profile="compact-n10-n50-v1", rate=100,
                            warmup=0, duration=60, drain=15, publication_test=self.plan)
        self.binaries = dict(mysticeti="node", replay="replay")
        self.n = 4
        self.cfg = native.native.settings(self.options, self.n, "mysticeti")

    def fixture(self, i):
        root = self.root / f"worker-{i}"
        root.mkdir()
        (role, _, env), = native.native.launches("mysticeti", root, i, self.binaries,
                                                self.cfg, sys.executable, None)
        self.assertEqual(role, "validator")
        self.assertEqual(env["BENCHMARK_COHORT_OBSERVER"], "full")
        self.assertEqual(env["DELUGI_BENCH_PUBLICATION_DIR"], str(root / "publication"))
        self.assertNotIn("BENCHMARK_DRAIN_DIR", env)
        self.assertNotIn("DELUGI_LOCAL_OMISSION_DIR", env)
        manifest = (root / "publication/schedule.txt").read_bytes()
        self.assertEqual(manifest, pub.schedule(self.plan, self.n, "mysticeti-c"))
        # Give every peer a fresh original copy for 40 different rounds.
        offsets = manifest.decode().splitlines()[1].split()
        with (root/f"publication/replica-{i}.csv").open("x") as out:
            out.write("elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target\n")
            seq = 0
            for rnd in range(1,41):
                ref = struct.pack("<QQQ32s",i,rnd,32,bytes([rnd])*32).hex()
                for peer in range(self.n):
                    if peer == i:
                        continue
                    omit = i==0 and not self.plan["control"] and seq%100==int(offsets[seq//100])
                    at = 15_000_000 + rnd * 1000
                    out.write(f"{at},{seq},{peer},OWN_BLOCK,1607,{int(omit)},{ref},1,0,{int(i==0 and rnd==1)}\n")
                    seq += 1
        (root/f"publication/release-{i}.csv").write_text("elapsed_us,peer,key\n")
        # Neither unrelated files in the worker directory nor keys are public.
        (root/"private.key").write_bytes(b"private")
        request = dict(nonce="a"*32, plan_sha256="b"*64, settings=self.cfg, protocol="mysticeti",
                       host={"replica":i}, compression="gzip")
        state = dict(status="completed",replica=i,
                     publication_files_sha256=native.publication_files(root,self.cfg,i))
        (root/"result.json").write_text(json.dumps(state))
        return root, state, request

    def test_wan_planning_and_ordinary_placement_isolation(self):
        hosts = [dict(replica=i,advertised=f"10.231.0.{i+1}:8000",network_interface="wg0",
                      python_executable=sys.executable) for i in range(31)]
        release = dict(protocol="mysticeti",nonce="b"*32,pin={},build_recipe=dict(
                       kind=native.unified.KIND,profile="mysticeti-c"),
                       archive_sha256="a"*64,source_bundle_sha256="c"*64)
        values = dict(self.options,network=dict(mode="observed-wan-v1",rate_mbps=100,delay_ms=0))
        with patch.object(native.unified,"bound_hosts",return_value=hosts):
            selected = native.plan(release,values)
        self.assertTrue(native.arm_barrier(selected))
        self.assertEqual(selected["settings"]["publication_test"],self.plan)
        self.assertFalse(native.can_sample_logs(selected["settings"]))
        self.assertFalse(native.compact_drain("mysticeti",self.cfg))
        self.assertIn("scripts/robustness/wan_publication.py",selected["runtime_sources"])
        opts = dict(self.options)
        del opts["publication_test"]
        ordinary = native.native.settings(opts,31,"mysticeti")
        self.assertNotIn("publication_test",ordinary)
        self.assertFalse(native.arm_barrier(dict(selected,settings=ordinary)))
        (_,_,env), = native.native.launches("mysticeti", self.root, 0, self.binaries,
                                           ordinary, sys.executable, None)
        inherited = dict(DELUGI_LOCAL_OMISSION_DIR="stale",DELUGI_BENCH_PUBLICATION_DIR="stale")
        effective = native.native.child_environment("mysticeti",env,inherited)
        self.assertFalse(set(effective) & set(inherited))
        self.assertFalse((self.root/"publication").exists())

    def test_invalid_cases_and_legacy_binary_are_rejected(self):
        for changes in (dict(drain=5),dict(warmup=1),dict(faulty=[0]),
                        dict(population_profile=None),dict(duration=30),
                        dict(publication_test=dict(self.plan,kind="delay",delay_ms=500))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                native.native.settings(self.options|changes,self.n,"mysticeti")
        with self.assertRaises(ValueError):
            native.native.settings(self.options,self.n,"autobahn")
        with self.assertRaisesRegex(ValueError,"integrated"):
            native.native.launches("mysticeti",self.root,0,dict(mysticeti="node"),
                                   self.cfg,sys.executable,None)
        self.assertFalse((self.root/"publication").exists())

    def test_publication_genesis_selects_signed_peers_in_both_arms(self):
        def generate(argv, **kwargs):
            genesis = Path(argv[argv.index("--working-directory")+1])
            genesis.mkdir()
            for name in ["committee", "public-config", *[f"private-config-{i}" for i in range(self.n)]]:
                (genesis / f"{name}.yaml").touch()
            return SimpleNamespace(stdout="")

        peers = [f"10.0.0.{i+1}" for i in range(self.n)]
        for arm in ("control", "loss", "ordinary"):
            with self.subTest(arm=arm):
                folder = self.root / arm
                folder.mkdir()
                options = dict(self.options)
                if arm == "ordinary":
                    del options["publication_test"]
                else:
                    options["publication_test"] = dict(self.plan, control=arm=="control")
                cfg = native.native.settings(options, self.n, "mysticeti")
                native.native.generate("mysticeti", folder, peers, self.binaries, cfg, "trial", run=generate)
                parameters = (folder/"fixture/node-parameters.yaml").read_text()
                self.assertIn("enable_synchronizer: false", parameters)
                expected = "native_port10x" if arm == "ordinary" else "explicit_signed"
                self.assertIn(f"port_mode: {expected}", parameters)

    def transfer(self):
        hosts = {}
        for i in range(self.n):
            worker,state,request = self.fixture(i)
            stream = io.BytesIO()
            with patch.object(native,"checked_root",return_value=worker):
                native.export_evidence(request,stream)
            host = self.root/f"host-{i}"
            host.mkdir()
            native.runtime_evidence.unpack(io.BytesIO(gzip.decompress(stream.getvalue())),host,
                expected_metadata=dict(nonce=request["nonce"],replica=i,plan_sha256=request["plan_sha256"]))
            self.assertEqual({str(p.relative_to(host)) for p in host.rglob("*") if p.is_file()},
                             {"result.json",*native.publication_names(i)})
            hosts[i] = dict(result=state)
        return hosts

    def test_transfer_and_controller_replay(self):
        hosts = self.transfer()
        report = native.merge_publications(self.root,self.cfg,hosts)
        self.assertEqual(report, pub.verify(self.root/"publication",self.plan,self.n,"mysticeti-c"))
        self.assertEqual(len(list((self.root/"publication").iterdir())),1+2*self.n)
        with self.assertRaises(FileExistsError):
            native.merge_publications(self.root,self.cfg,hosts)

    def test_control_uses_same_validator_and_records_with_zero_losses(self):
        self.plan["control"] = True
        self.cfg = native.native.settings(self.options, self.n, "mysticeti")
        report = native.merge_publications(self.root, self.cfg, self.transfer())
        self.assertEqual(report, pub.verify(self.root/"publication", self.plan, self.n, "mysticeti-c"))

    def test_local_origin_series_preserves_unadmitted_and_censors_after_drain(self):
        hosts, expected = {}, []
        cfg = native.native.settings(dict(self.options, rate=4), self.n, "mysticeti")
        for i in range(self.n):
            folder = self.root / f"host-{i}"
            folder.mkdir()
            start = 100_000 * (i + 1)
            end = start + 60_000_000
            cutoff = end + 15_000_000
            rows = [dict(event="start", origin=i, elapsed_us=start, window_start_us=start,
                         window_end_us=end, observed_us=cutoff, rate=1, count=cfg["counts"][i],
                         global_rate=cfg["rate"], honest_origin_count=self.n, origin_rank=i,
                         population_profile=cfg["population_profile"], useful_bytes=8)]
            for seq, delay in enumerate([0, 1_000_000]):
                key = native.native.mysticeti.cohort_request_id(i, seq, 8)
                finish = start + 980_000 if seq == 0 else cutoff + 100
                rows.extend([
                    dict(event="admitted", request_id=key, elapsed_us=start+delay+800_000),
                    dict(event="batch", exact_batch_id=str(seq), payload_bytes=48, elapsed_us=finish),
                    dict(event="materialized", request_id=key, origin=i, sequence=seq, useful_bytes=8,
                         output_index=seq, exact_batch_id=str(seq), elapsed_us=finish, origin_eligible=True)])
            journal = folder/"cohort.jsonl"
            journal.write_text("".join(json.dumps(row)+"\n" for row in rows))
            digest = native.prep.sha(journal)
            archive = native.native.archive_ledger("mysticeti", folder, i, cfg, 0, frozen_us=cutoff+200)
            evidence = dict(journal_sha256=digest, proof=dict(full_journal_sha256=digest),
                            declared_observed_us=cutoff, frozen_us=cutoff+200)
            hosts[str(i)] = dict(result=dict(status="completed", replica=i, native_output=evidence,
                                             cohort_archive=dict(sha256=archive.index_sha256)))
            expected.extend([(i, 800_000, 980_000), (i, 1_800_000, None)] + [(i, None, None)]*58)
        result = dict(status="completed", hosts=hosts, publication_evidence={},
                      agreement=dict(native_order_fidelity=dict(status="verified")))
        self.assertEqual(list(mysticeti_origins(self.root, result)), expected)
        resolved = dict(protocol="mysticeti-c", nodes=self.n,
                        allocation=dict(counts=cfg["counts"], total_requests=sum(cfg["counts"])),
                        effective=dict(duration=dict(measure_s=60, drain_s=15), publication_test=self.plan))
        metrics = result["publication_metrics"] = wan_metrics.export(self.root, resolved, result)
        self.assertEqual((metrics["planned"], metrics["admitted"], metrics["completed"]), (240, 8, 4))
        wan_metrics.verify(self.root, resolved, result)
        with journal.open("a") as out:
            out.write("tamper\n")
        with self.assertRaisesRegex(ValueError, "journal or cutoff"):
            list(mysticeti_origins(self.root, result))

    def test_ledger_tampering_rejected_at_both_boundaries(self):
        hosts = self.transfer()
        for parent in ["worker-0", "host-0"]:
            with (self.root/parent/"publication/replica-0.csv").open("a") as f:
                f.write("bogus\n")
        request = dict(settings=self.cfg,host=dict(replica=0),protocol="mysticeti")
        with patch.object(native,"checked_root",return_value=self.root/"worker-0"), \
             self.assertRaisesRegex(ValueError,"native publication evidence"):
            native.export_evidence(request,io.BytesIO())
        with self.assertRaisesRegex(ValueError,"host receipt"):
            native.merge_publications(self.root,self.cfg,hosts)

    def test_missing_or_substituted_schedule_cannot_seal(self):
        worker,_,_ = self.fixture(0)
        (worker/"publication/schedule.txt").rename(worker/"original")
        with self.assertRaises(ValueError):
            native.publication_files(worker,self.cfg,0)
        (worker/"publication/schedule.txt").symlink_to(worker/"original")
        with self.assertRaises(ValueError):
            native.publication_files(worker,self.cfg,0)


if __name__ == "__main__":
    unittest.main()
