"""Offline profile checks and an opt-in four-process loopback regression."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "benchmark"), str(ROOT / "scripts")]
from bench import config as fabric
import campaign_adapters as adapters
import campaign_plot
import common_sustained_remote as remote
import latency_decomposition
import run_sustained
import spec_provenance as spec
import sweep_results as sweep


class CompactVote(unittest.TestCase):
    def test_fabric_opt_in_preserves_committee_and_authenticates_addendum(self):
        params = fabric.read(ROOT / "benchmark/parameters.delugi-n50.example.json")
        verifier = {"binary": "/fixture/node", "build_receipt": "/fixture/receipt"}
        original = adapters.resolve(fabric.parameters(params), "delugi", 50, 100)
        self.assertNotIn("compact_vote", original["effective"])
        params["node"]["protocol_options"]["delugi"]["compact_vote"] = True
        row = adapters.resolve(fabric.parameters(params), "delugi", 50, 100)
        self.assertEqual(row["effective"]["committee"], spec.N50_COMMITTEE)
        self.assertEqual(row["effective"]["evaluation_role"], "experimental_compact_vote")
        self.assertEqual(row["effective"]["compact_vote_proof_sha256"], spec.COMPACT_VOTE_SHA256)
        hosts = [dict(replica=i, artifact={"directory": "/fixture", "binary_sha256": "a"*64})
                 for i in range(50)]
        path = ROOT / spec.N50_MANIFEST
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            self.assertIn("--compact-vote", adapters.local_command(row, verifier, output))
            self.assertNotIn("--compact-vote", adapters.local_command(original, verifier, output))
            with patch.object(spec, "validate_spec", return_value=(
                    path, path.read_bytes(), json.loads(path.read_bytes()), output, [])), \
                    patch("run_network.verify_shared_delugi_build"), \
                    patch("run_network.archive_shared_delugi_build", return_value={}), \
                    patch.object(remote, "DelugiDeployment"), \
                    patch.object(remote.delugi, "run_trial", return_value={}) as trial:
                remote.run_delugi(row, {"hosts": hosts}, verifier, output / "mock",
                                  network_mode="observed-wan-v1")
            self.assertIs(trial.call_args.kwargs["compact_vote"], True)
            del row["effective"]["compact_vote"]
            with self.assertRaisesRegex(ValueError, "compact_vote"):
                adapters.local_command(row, verifier, output)
        for enabled, mode in [(True, "canonical"), (True, "recovery_strict"), (1, "recovery")]:
            with self.assertRaises(ValueError):
                spec.compact_vote_profile(enabled, mode)
        with patch.object(spec, "COMPACT_VOTE_SHA256", "0"*64), self.assertRaises(ValueError):
            spec.compact_vote_proof()

    def test_repair_evidence_on_replay_and_separate_curves(self):
        controls = {"compact_vote": True}
        row = dict(protocol="delugi", nodes=4, rate=100, case="healthy", duration_s=1,
                   status="passed", phase="coarse")
        trial = spec.compact_vote_profile(True, "recovery")
        trial["descriptor_repair"] = {i: dict(requests=int(i == 3), replies=int(i in (1, 2)),
                                               accepted=int(i == 3), pending=0) for i in range(4)}
        trial["cohort"] = dict(scheduled=100, completed=100, window={"unique_completion_tps": 100})
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "manifest.json").write_text(json.dumps({"status": "passed", "trial": trial}))
            replay = sweep.local_result("delugi", tmp)
        sweep.check_controls(replay, row, controls)
        metrics = dict(row, **sweep.metrics(replay, row))
        self.assertEqual(metrics["descriptor_replies"], 2)
        self.assertIn("compact VOTE", campaign_plot._signature_label("delugi", [metrics]))
        with self.assertRaises(ValueError):
            campaign_plot._signature_label("delugi", [metrics, row])
        with self.assertRaises(ValueError):
            sweep.grouped([metrics, dict(row, goodput_tps=100)])
        with self.assertRaises(ValueError):
            sweep.check_controls(replay, row, {})
        replay["descriptor_repair"]["3"]["accepted"] = 2
        with self.assertRaises(ValueError):
            sweep.check_controls(replay, row, controls)

    def test_missing_local_proposal_is_never_filled_by_repair_time(self):
        events = [dict(event=name, detail={"digest": "a"})
                  for name in ("descriptor_accepted", "prefix_release")]
        with self.assertRaisesRegex(ValueError, "recovered_descriptor_without_local_proposal"):
            latency_decomposition.request_stages({}, {}, {}, {"round": 1}, {1: events})

    @unittest.skipUnless(os.environ.get("DELUGI_COMPACT_VOTE_BINARY"),
                         "requires a release delugi-replica binary and local TCP sockets")
    def test_selective_omission_on_authenticated_loopback(self):
        binary = Path(os.environ["DELUGI_COMPACT_VOTE_BINARY"]).resolve()
        for mode in spec.PROPOSAL_COMPRESSION:
            with self.subTest(proposal_compression=mode):
                self.check_selective_omission(binary, mode)

    def check_selective_omission(self, binary, mode):
        # Replica 0 still serves 1 and 2 but omits every message to 3 for
        # the first second of load, including its proposals and repair replies.
        with tempfile.TemporaryDirectory() as tmp:
            result = run_sustained.run_trial(
                binary, Path(tmp) / "local", 100, 0, 2, useful_bytes=250, nodes=4,
                global_arrivals=True, bound_ms=100, drain_seconds=5, ordering_mode="recovery",
                compact_vote=True, proposal_compression=mode,
                fault_replica=0, fault_scope="all", fault_duration=1,
                fault_peers=[3], causal_trace={"detail_stride": 64, "max_events": 500000})
            self.assertEqual(result["status"], "passed", result.get("error"))
            self.assertEqual(result.get("proposal_compression", "off"), mode)
            if mode != "off":
                counters = result["proposal_compression_stats"]["whole_run"]
                self.assertGreater(counters["compressed"], 0)
                self.assertGreater(counters["received_compressed"], 0)
                self.assertEqual(counters["rejected_compressed"], 0)
            self.assertTrue(result["cohort_authentication"]["verified"])
            self.assertEqual(result["cohort"]["completed"], 200)
            self.assertGreater(result["fault_accounting"][0]["PROPOSE"]["messages"], 0)
            self.assertGreater(result["fault_accounting"][0]["DESCRIPTOR"]["messages"], 0)
            self.assertGreater(result["finite_run_written_categories"]["repair_bytes"], 0)
            repaired = result["descriptor_repair"][3]
            self.assertGreater(repaired["accepted"], 0)
            self.assertEqual(repaired["pending"], 0)
            print(json.dumps(dict(proposal_compression=mode, completed=result["cohort"]["completed"],
                                  omitted_proposals=result["fault_accounting"][0]["PROPOSE"]["messages"],
                                  omitted_replies=result["fault_accounting"][0]["DESCRIPTOR"]["messages"],
                                  repair_bytes=result["finite_run_written_categories"]["repair_bytes"],
                                  repair=result["descriptor_repair"])), flush=True)
