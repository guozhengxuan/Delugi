"""Offline checks of the reviewed 50-member extension. No SSH, cloud or peer traffic."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "benchmark"), str(ROOT / "scripts")]
from bench import config as fabric
import campaign_adapters as adapters
import common_sustained_remote as remote
import compact_campaign as campaign
import run_network
import run_sustained
import spec_provenance as spec


class DelugiFifty(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.path = ROOT / spec.N50_MANIFEST
        self.raw = self.path.read_bytes()
        self.pin = json.loads(self.raw)
        self.params = fabric.read(ROOT / "benchmark/parameters.delugi-n50.example.json")
        self.config = fabric.parameters(self.params)
        self.verifier = {"binary": "/fixture/node", "build_receipt": "/fixture/receipt"}

    def sources(self):
        # Unit tests do not require a sibling manuscript checkout. Use the exact
        # manifest bytes and substitute only the external source verification.
        return patch.object(spec, "validate_spec", return_value=(
            self.path, self.raw, self.pin, self.tmp, []))

    def test_parent_pins_review_and_archival(self):
        parent = (ROOT / "provenance/spec-2026-12-17.json").read_bytes()
        review = self.pin["review"]
        self.assertEqual(hashlib.sha256(parent).hexdigest(), review["parent_manifest_sha256"])
        self.assertEqual(self.pin["files"], json.loads(parent)["files"])
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), spec.N50_REVIEW_SHA256)
        self.assertEqual(review["committee_extension"], {
            "nodes": 50, "faults": 16, "quorum": 34, "amplification": 17,
            "witnesses": 17, "mixed_non_support": 32, "history_lag": 3,
            "max_scan_distance": 48, "ordering_mode": "recovery",
            "resource_profile": "complete-64mib-n50-v1"})
        with self.sources():
            receipt = spec.archive_current_spec(self.path, self.tmp, ordering_mode="recovery", nodes=50)
            spec.verify_spec_unchanged(receipt)
        self.assertEqual(receipt["review"], review)
        self.assertEqual(receipt["ordering"], spec.n50_ordering())
        self.assertEqual((self.tmp / receipt["archived_manifest"]).read_bytes(), self.raw)
        for raw in (parent, self.raw + b" "):
            with self.assertRaisesRegex(ValueError, "3f"):
                spec.validate_ordering_spec(json.loads(raw), "recovery", nodes=50,
                                            manifest_sha256=hashlib.sha256(raw).hexdigest())

    def test_generator_plan_timers_and_allocation(self):
        generated = fabric.example_parameters(50)
        generated["bench"]["protocols"] = ["delugi"]
        generated["node"]["protocol_options"] = {"delugi": generated["node"]["protocol_options"]["delugi"]}
        self.assertEqual(generated, self.params)
        with self.sources():
            plan = campaign.create_plan(self.config)
            row, = adapters.resolve_plan(plan)
        self.assertEqual((row["nodes"], row["case"]), (50, "healthy"))
        self.assertEqual(row["allocation"]["counts"], [40] * 50)
        e = row["effective"]
        self.assertEqual(e["committee"], {"nodes": 50, "faults": 16, "quorum": 34, "amplification": 17})
        self.assertEqual((e["ordering_mode"], e["history_lag"], e["exclusion"]),
                         ("recovery", 3, "strict_and_mixed"))
        self.assertEqual(e["timing"], {"Delta_ms": 2000, "progress_catchup_ms": 2000,
            "catchup_ms": 6000, "mute_ms": 4000, "missing_proposal_ms": 8000,
            "round_timer_ms": 10000, "header_missing_body_ms": 2000, "header_full_body_ms": 4000,
            "vote_entry_ms": 6000})
        args = adapters.local_command(row, self.verifier, self.tmp, seconds=20)
        for key, value in (("--resource-profile", spec.N50_PROFILE), ("--nodes", "50"),
                           ("--duration", "20"), ("--drain", "15"), ("--useful-bytes", "256"),
                           ("--spec-snapshot", str(self.path)), ("--ordering-mode", "recovery")):
            self.assertEqual(args[args.index(key) + 1], value)

    def test_n31_two_stream_resource_floor(self):
        spec.validate_recovery_committee(31, 'recovery', transport={'max_reader_connections': 60})
        for overrides in ({'max_reader_connections':59}, {'max_inflight_bytes': 64*1024**2}):
            with self.assertRaisesRegex(ValueError, "n=31 recovery requires"):
                spec.validate_recovery_committee(31, 'recovery', transport=overrides)

    def test_incompatible_modes_and_transport_fail_before_launch(self):
        for overrides in ({"ordering_mode": "recovery_timers"}, {"ordering_mode": "recovery_strict"},
                          {"resource_profile": "complete-32mib-n31-v1"}, {"quorum": 33},
                          {"transport": {"max_reader_connections": 97}},
                          {"transport": {"max_inflight_bytes": 128 * 1024**2}},
                          {"transport": {"max_inflight_frames": 1}},
                          {"transport": {"max_deferred_frames_per_peer": 1}},
                          {"transport": {"outbox_capacity": 1}},
                          {"transport": {"max_inflight_bytes": 64 * 1024**2}},
                          {"transport": {"max_outstanding_bytes": 49 * (64 * 1024**2 + 520) - 1}}):
            cfg = copy.deepcopy(self.config)
            cfg["protocol_options"]["delugi"].update(overrides)
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                adapters.resolve(cfg, "delugi", 50, 100)
        cfg = copy.deepcopy(self.config)
        cfg["shared_transport"]["max_outstanding_bytes"] = 1024**3
        with self.sources(), self.assertRaisesRegex(ValueError, "max_outstanding_bytes"):
            campaign.create_plan(cfg)
        cfg = copy.deepcopy(self.config)
        cfg["specification"]["manifest"] = "provenance/spec-2026-12-17.json"
        with self.assertRaisesRegex(ValueError, "3f"):
            adapters.resolve(cfg, "delugi", 50, 100)

    def test_runner_requires_matching_review_before_key_generation(self):
        valid = {"manifest_sha256": spec.N50_REVIEW_SHA256, "ordering": spec.n50_ordering()}
        altered = copy.deepcopy(valid)
        altered["ordering"]["committee"]["quorum"] = 33
        with patch.object(run_sustained.subprocess, "run", side_effect=RuntimeError("before keygen")) as keygen:
            for index, pin in enumerate((None, altered, dict(valid, manifest_sha256="0"*64))):
                with self.assertRaises(ValueError):
                    run_sustained.run_trial("unused", self.tmp / str(index), 100, 0, 20, nodes=50,
                                            ordering_mode="recovery", specification=pin)
            keygen.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "before keygen"):
                run_sustained.run_trial("unused", self.tmp / "ok", 100, 0, 20, nodes=50,
                                        ordering_mode="recovery", specification=valid)
            self.assertEqual(keygen.call_args.args[0][-2:], ["--nodes", "50"])

    def test_all_process_snapshots_must_agree(self):
        cfg = dict(addresses=list(range(50)), bound_ms=1000, chunk_capacity=64,
                   resource_profile=spec.N50_PROFILE, ordering_mode="recovery")
        members = {i: dict(replica=i, ordering_mode="recovery", configuration_digest=[7]*32,
                           recovery_committee=spec.N50_COMMITTEE.copy(), construction={},
                           resource_profile=spec.N50_PROFILE) for i in range(50)}
        result = run_network.validate_recovery_snapshots(cfg, members)
        self.assertEqual(result["committee"]["quorum"], 34)
        for changes in ({"replica": 48}, {"configuration_digest": [8]*32}, {"resource_profile": None},
                        {"recovery_committee": dict(spec.N50_COMMITTEE, quorum=33)}):
            altered = dict(members)
            altered[49] = dict(members[49], **changes)
            with self.assertRaises(AssertionError):
                run_network.validate_recovery_snapshots(cfg, altered)
        del members[49]
        with self.assertRaises(AssertionError):
            run_network.validate_recovery_snapshots(cfg, members)

    def test_mocked_observed_wan_checks_members_and_preserves_review(self):
        row = adapters.resolve(self.config, "delugi", 50, 100)
        hosts = [dict(replica=i, artifact={"directory": "/fixture", "binary_sha256": "a"*64})
                 for i in range(50)]
        def invoke(label, inventory):
            return remote.run_delugi(row, {"hosts": inventory}, self.verifier, self.tmp / label,
                                      network_mode="observed-wan-v1")
        with self.sources(), patch("run_network.verify_shared_delugi_build"), \
                patch("run_network.archive_shared_delugi_build", return_value={}), \
                patch.object(remote, "DelugiDeployment") as deployment, \
                patch.object(remote.delugi, "run_trial", return_value={}) as trial:
            for label, subset in (("short", hosts[:-1]), ("duplicate", hosts[:-1]+[hosts[0]])):
                with self.assertRaisesRegex(ValueError, "inventory"):
                    invoke(label, subset)
            row["effective"]["committee"]["quorum"] = 33
            with self.assertRaisesRegex(ValueError, "committee"):
                invoke("wrong", hosts)
            trial.assert_not_called()
            deployment.assert_not_called()
            row["effective"]["committee"]["quorum"] = 34
            result = invoke("good", hosts)
            self.assertEqual(result["specification"]["manifest_sha256"], spec.N50_REVIEW_SHA256)
            self.assertEqual(deployment.call_args.args[0]["netem"],
                             {"delay_ms": 0, "rate_mbps": 100, "mode": "observed-wan-v1"})
            self.assertEqual(trial.call_args.args[2:], (100, 0, 20))
            args = trial.call_args.kwargs
            self.assertEqual((args["nodes"], args["useful_bytes"], args["drain_seconds"], args["bound_ms"]),
                             (50, 256, 15, 2000))
            self.assertEqual(args["specification"]["ordering"], spec.n50_ordering())
            self.assertEqual(args["resource_profile"], spec.N50_PROFILE)

    def streaming(self):
        return remote.DelugiDeployment({
            "schema": 1, "netem": {"mode": "observed-wan-v1", "delay_ms": 0, "rate_mbps": 100},
            "hosts": [dict(replica=i, ssh=f"user@host-{i}", advertised=f"10.0.0.{i+1}:9000",
                           control_port=9001, network_interface="eth0", identity_file=__file__,
                           known_hosts_file=__file__, binary={"path": "/fixture/node", "sha256": "a"*64},
                           artifact={"directory": "/fixture", "archive_sha256": "b"*64},
                           budget={"enforcement": "dedicated_host", "cpus": [0], "memory_bytes": 2**30})
                      for i in range(50)]})

    def test_prepare_uses_only_own_key_and_closes_all_partial_tunnels(self):
        for fail in (False, True):
            deployment = self.streaming()
            directory = self.tmp / str(fail)
            directory.mkdir()
            uploads = []
            keys = [f"/fixture/key-{i}" for i in range(50)]
            cfg = dict(addresses=[None]*50, key_files=keys, max_runtime_ms=360000,
                       storage_profile="shared-rocksdb-written-v1")
            deployment.rpc = lambda host, req: {"binary_sha256": "a"*64}
            deployment.execute = lambda *a, **kw: Mock(stdout=json.dumps({"binary_sha256": "a"*64}))
            deployment.upload = lambda host, path, target: uploads.append((host["replica"], path, target))
            ready = threading.Barrier(2, timeout=5)
            def tunnel(command, **kwargs):
                if command[-1] in ("user@host-0", "user@host-1"):
                    ready.wait()
                if fail and command[-1] == "user@host-1":
                    raise RuntimeError("tunnel setup failed")
                process = Mock()
                process.poll.side_effect = [None, 0]
                return process
            with patch("remote_deployment.unused_addresses",
                       return_value=[f"127.0.0.1:{12000+i}" for i in range(50)]), \
                 patch("remote_deployment.subprocess.Popen", side_effect=tunnel):
                try:
                    if fail:
                        with self.assertRaisesRegex(RuntimeError, "tunnel setup failed"):
                            deployment.prepare(cfg, directory)
                    else:
                        controller = deployment.prepare(cfg, directory)
                        self.assertEqual(controller["control_addresses"][49], "127.0.0.1:12049")
                        self.assertEqual(len(deployment.tunnels), 50)
                        for i in range(50):
                            self.assertIn((i, keys[i], deployment.remote_directory + f"/key-{i}.json"), uploads)
                        self.assertEqual(len([p for _, p, _ in uploads if p in keys]), 50)
                finally:
                    self.assertTrue(deployment.close()["tunnels_closed"])
            self.assertGreaterEqual(len(deployment.tunnels), 1)
            self.assertTrue(all(stream.closed for _, stream in deployment.tunnels))

    def test_concurrent_streaming_wan_echoes_stop_even_on_failed_readiness(self):
        for failure in (False, True):
            deployment = self.streaming()
            ready = threading.Barrier(50, timeout=8)
            echoes, signals = [], []
            def echo(command, **kwargs):
                process = Mock(stdin=io.StringIO(), stdout=io.StringIO('{"ready":true}\n'), stderr=io.StringIO())
                process.stdout.host = command[-2]
                process.poll.side_effect = [None, 0]
                echoes.append(process)
                return process
            def select(inputs, write, errors, timeout):
                ready.wait()
                failed = failure and inputs[0].host == "user@host-0"
                return ([] if failed else inputs), [], []
            def rpc(host, request):
                if request["action"] == "signal":
                    self.assertEqual(request["nonce"], deployment.nonce)
                    signals.append((host["replica"], request["state"]))
                    return {}
                self.assertEqual(request["action"], "probe")
                self.assertEqual(len(echoes), 50)
                return {"median_rtt_ms": 50, "samples_ms": [50]*20}
            deployment.rpc = rpc
            with patch("remote_deployment.subprocess.Popen", side_effect=echo), \
                 patch("remote_deployment.select.select", side_effect=select):
                if failure:
                    with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                        deployment.configure_network()
                else:
                    evidence = deployment.configure_network()
                    self.assertEqual(len(evidence["observed_rtt"]), 50)
                    self.assertFalse(evidence["synthetic_network_changes"])
            self.assertEqual(sorted(i for i, _ in signals), list(range(50)))
            self.assertEqual(len({state for _, state in signals}), 50)
            self.assertTrue(all(p.stdin.closed and p.stdout.closed and p.stderr.closed for p in echoes))


if __name__ == "__main__":
    unittest.main()
