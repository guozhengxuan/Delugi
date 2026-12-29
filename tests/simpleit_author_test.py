"""Bind the Simple-IT author-collected experiment to its actual native counters."""
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path[:0] = [str(SCRIPTS), str(SCRIPTS / "baselines")]
import replica_evidence
import run_simpleit_local as runner
from baselines import autobahn_threshold as threshold, native_placement, simpleit_remote


PROTOCOL = "simpleit-mempool"
MODE = "simpleit-mempool-author-v1"
CONTROLS = dict(threshold_signatures=True, threshold_lanes_only=True, author_collected=True)
KEY = "a" * 64


def member(i):
    return base64.b64encode(bytes([i]) * 32).decode()


def counters(n, omit=None):
    return {str(i): dict(schema="autobahn-threshold-v1", signer=threshold.authority(member(i)),
                         public_sha256=KEY, phases={
                             phase: {op: int(phase == "prepare" and op != omit) for op in threshold.OPS}
                             for phase in threshold.PHASES}) for i in range(n)}


class SimpleITAuthor(unittest.TestCase):
    def test_opt_in_survives_adapters_plotting_and_replay(self):
        import campaign_adapters
        import campaign_execute
        import campaign_plot
        import sweep_results
        from run_sweep import parameters
        config = parameters(json.loads((SCRIPTS.parent / "benchmark/configs/sweep.parameters.json").read_bytes()))
        config.update(protocols=[PROTOCOL], committees=[31], protocol_options={PROTOCOL: CONTROLS.copy()})
        resolved = campaign_adapters.resolve(config, PROTOCOL, 31, 20_000)
        args = campaign_adapters.local_command(resolved, {"source_build_receipt": "test"}, "unused")
        self.assertIn("--author-collected", args)
        self.assertIn("--threshold-lanes-only", args)
        self.assertIs(campaign_execute.native_settings(resolved)["author_collected"], True)
        options = simpleit_remote.profile(CONTROLS)
        run = dict(options, nodes=31, case="healthy", threshold_public_sha256=KEY)
        result = dict(run, threshold_metrics=runner.summarize_threshold(counters(31), run))
        row = dict(protocol=PROTOCOL, nodes=31, case="healthy")
        sweep_results.check_controls(result, row, CONTROLS)
        with self.assertRaises(ValueError):
            sweep_results.check_controls(dict(result, author_collected=False), row, CONTROLS)
        row.update(status="completed", signature_mode=MODE, threshold_lanes_only=True)
        self.assertIn("author-collected", campaign_plot._signature_label(PROTOCOL, [row]))
        with self.assertRaises(ValueError):
            campaign_plot._signature_label(PROTOCOL, [row, dict(row, signature_mode="simpleit-mempool-threshold-v1")])

    def test_opt_in_requires_threshold_lanes_and_opt_rbc(self):
        profile = simpleit_remote.profile(CONTROLS)
        self.assertEqual(profile, dict(**CONTROLS, signature_mode=MODE, ordering_rbc="opt-rbc",
                                       use_fast_path=False))
        legacy = simpleit_remote.profile(dict(threshold_signatures=True))
        self.assertNotIn("author_collected", legacy)
        self.assertEqual(legacy["signature_mode"], "simpleit-mempool-threshold-v1")
        self.assertEqual(simpleit_remote.profile({})["signature_mode"], "native")
        for change in (dict(threshold_signatures=False), dict(threshold_lanes_only=False),
                       dict(use_fast_path=True), *(dict(author_collected=x) for x in (1, 0, "true", None))):
            options = dict(CONTROLS, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                simpleit_remote.profile(options)
            with self.subTest(change=change), self.assertRaises(ValueError):
                runner.prepare(None, PROTOCOL, ".", **options)
        with self.assertRaisesRegex(ValueError, "Mempool"):
            runner.prepare(None, "simpleit-dispersed", ".", **CONTROLS)

    def test_generated_workloads_and_run_bind_the_same_mode(self):
        # Mock key creation only. Exercise the real placement, configuration
        # writer and per-replica validation, without launching a process.
        def make_key(args, **_):
            path = Path(args[args.index("--filename") + 1])
            path.write_text(json.dumps({"name": member(int(path.stem.split("-")[-1]))}))

        def threshold_keys(binary, committee, private, *, schema):
            self.assertEqual(schema, "simpleit-mempool-threshold-v1")
            (committee.parent / threshold.PUBLIC).write_bytes(b"test keys")
            return threshold.public_hash(committee.parent)

        cfg = native_placement.settings(dict(CONTROLS, warmup=0), 4, PROTOCOL)
        with tempfile.TemporaryDirectory() as temp, patch.object(runner.subprocess, "run", make_key), \
                patch.object(threshold, "generate", threshold_keys), \
                patch.object(runner.simpleit_auth, "certificates", return_value=dict(configs={i: "tls" for i in range(4)},
                                                                                     ca_sha256=KEY)):
            fixture = Path(temp) / "fixture"
            simpleit_remote.generate(PROTOCOL, temp, [f"127.0.0.{i+1}" for i in range(4)],
                                     {"node": "node", "cli": "cli"}, cfg, "1"*32)
            run = json.loads((fixture / "remote-run.json").read_bytes())
            self.assertIs(run["author_collected"], True)
            self.assertEqual(run["signature_mode"], MODE)
            for i in range(4):
                name, key = simpleit_remote.check_scope(fixture, i, cfg, run)
                self.assertEqual((name, key), (member(i), run["threshold_public_sha256"]))
            for change in (dict(author_collected=False), dict(signature_mode="simpleit-mempool-threshold-v1")):
                with self.assertRaisesRegex(ValueError, "scope"):
                    simpleit_remote.check_scope(fixture, 0, cfg, dict(run, **change))
            path = fixture / "workload-0.json"
            workload = json.loads(path.read_bytes())
            del workload["author_collected"]
            path.write_text(json.dumps(workload))
            with self.assertRaisesRegex(ValueError, "scope"):
                simpleit_remote.check_scope(fixture, 0, cfg, run)

            # Archive relocation must not change any signed workload bytes.
            # The native verifier checks all three path and digest bindings.
            worker = Path(temp) / "ephemeral"
            worker.mkdir()
            simpleit_remote.generate(PROTOCOL, worker, [f"127.0.0.{i+1}" for i in range(4)],
                                     {"node": "node", "cli": "cli"}, cfg, "1"*32, portable=True)
            replay = Path(temp) / "replay"
            worker.rename(replay)
            public = json.loads((replay/"fixture/public-config.json").read_bytes())
            for i, replica in enumerate(public["replicas"]):
                self.assertEqual(replica["output"], f"fixture/observer-{i}")
                path = replay / replica["workload"]
                self.assertEqual(path, replay/f"fixture/workload-{i}.json")
                self.assertEqual(replica["workload_sha256"], runner.owned.sha256(path))
                self.assertEqual(json.loads(path.read_bytes())["directory"], replica["output"])

    def test_one_strong_phase_for_all_committee_sizes(self):
        for n in (4, 6, 31, 50):
            run = dict(CONTROLS, nodes=n, case="healthy", threshold_public_sha256=KEY,
                       signature_mode=MODE)
            rows = counters(n)
            report = runner.summarize_threshold(rows, run)
            self.assertEqual(report["totals"], dict.fromkeys(threshold.OPS, n))
            for op in threshold.OPS:
                with self.subTest(n=n, op=op), self.assertRaisesRegex(ValueError, "prepare " + op):
                    runner.summarize_threshold(counters(n, omit=op), run)
            for phase in ("availability", "fast", "confirm"):
                rows["0"]["phases"][phase]["sign"] = 1
                with self.subTest(n=n, phase=phase), self.assertRaises(ValueError):
                    runner.summarize_threshold(rows, run)
                rows["0"]["phases"][phase]["sign"] = 0
            with self.assertRaises(ValueError):
                runner.summarize_threshold(rows, dict(run, author_collected=False))

    def test_native_finish_retains_collection_mode(self):
        n = 31
        cfg = native_placement.settings(dict(CONTROLS, warmup=0, rate=20_000, duration=30,
                                              useful_bytes=25), n, PROTOCOL)
        rows = counters(n)
        result = dict(hosts=[dict(result=dict(threshold_metrics=rows[str(i)], origin_stages={}))
                             for i in range(n)])
        ceremony = {str(i): dict(authority=member(i), threshold_public_sha256=KEY) for i in range(n)}
        reports = [dict(binding=dict(public=KEY, authority=member(i))) for i in range(n)]
        with patch.object(replica_evidence, "finish", return_value={}):
            replica_evidence.native_finish(result, PROTOCOL, cfg, "trial", ceremony, reports)
        self.assertEqual(result["signature_mode"], MODE)
        self.assertEqual(result["threshold_metrics"]["totals"], dict.fromkeys(threshold.OPS, n))
        self.assertEqual(sum(cfg["counts"]), 600_000)


if __name__ == "__main__":
    unittest.main()
