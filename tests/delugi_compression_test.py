"""Offline checks for experimental Delugi proposal encoding and evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "benchmark"), str(ROOT / "scripts")]
from bench import config as fabric, logs
import campaign_adapters as adapters
import campaign_frontier
import campaign_plot
import common_sustained_remote as remote
import run_network as network
import run_sustained as sustained
import run_tcp_delay as delayed
import spec_provenance as spec
import sweep_results as sweep

ENABLED = {"proposal_compression": "zstd-1"}
ENCODINGS = ("zstd-1", "poa-v1", "poa-v1+zstd-1")


class Controls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_cli_default_and_fixed_campaign_control(self):
        parser = argparse.ArgumentParser()
        network.add_ordering_arguments(parser)
        self.assertNotIn("proposal_compression", delayed.trial_options(parser.parse_args([])))
        plain = network.ordering_options(100)
        self.assertEqual(plain, {"ordering_mode": "recovery", "ordering_batch": True})
        base = spec.scheduling_provenance(plain)
        for mode in ENCODINGS:
            with self.subTest(mode=mode):
                opts = delayed.trial_options(parser.parse_args(["--proposal-compression", mode]))
                self.assertEqual(opts["proposal_compression"], mode)
                enabled = {"proposal_compression": mode}
                self.assertEqual(network.ordering_options(100, **enabled), {**plain, **enabled})
                self.assertEqual(spec.scheduling_provenance({**plain, **enabled}),
                                 dict(base, **enabled, proposal_compression_role="experimental"))
                config = {"native_tuning": {"delugi": enabled}}
                campaign_frontier.tuning_options(config, "delugi")
                config["native_tuning_grid"] = {"delugi": [enabled]}
                with self.assertRaises(ValueError):
                    campaign_frontier.tuning_options(config, "delugi")
        for invalid in (True, None, "zstd", "on", "poa", "poa-v1+zstd-2"):
            with self.assertRaises(ValueError):
                network.ordering_options(100, proposal_compression=invalid)

    def test_archive_without_the_control_can_only_replay_off(self):
        source = self.tmp / "binary-source/core/delugi/src"
        source.mkdir(parents=True)
        (source / "wire.rs").write_text(
            f'pub fn bind_recovery() {{ hash("{spec.RECOVERY_WIRE_PROFILE}") }}')
        delayed.verify_archived_ordering_config(self.tmp)
        with self.assertRaisesRegex(RuntimeError, "lacks proposal compression"):
            delayed.verify_archived_ordering_config(self.tmp, **ENABLED)
        (source / "process.rs").write_text("pub struct Config {pub proposal_compression: ProposalCompression}")
        delayed.verify_archived_ordering_config(self.tmp, **ENABLED)
        for mode in ("poa-v1", "poa-v1+zstd-1"):
            with self.assertRaisesRegex(RuntimeError, "lacks poa-v1"):
                delayed.verify_archived_ordering_config(self.tmp, proposal_compression=mode)
            (source / "compression.rs").write_text(f'#[serde(rename = "{mode}")]')
            delayed.verify_archived_ordering_config(self.tmp, proposal_compression=mode)

    def test_finite_and_sustained_configs_offline(self):
        keys = subprocess.CompletedProcess([], 0, '{"public_keys": [], "key_files": []}', "")
        for module, args in [(network, ({"silent": None}, 100, 20, 32)), (sustained, (100, 0, 20))]:
            for mode in ("off", *ENCODINGS):
                options = spec.compression_options(mode)
                folder = self.tmp / (module.__name__ + mode)
                with patch.object(module.subprocess, "run", return_value=keys), \
                        patch.object(module, "unused_addresses", return_value=["127.0.0.1:9999"] * 8), \
                        patch.object(module, "Child", side_effect=RuntimeError("offline after config")) as child:
                    module.run_trial(Path("/fixture/node"), folder, *args, **options)
                child.assert_called_once()
                config = json.loads((folder / "config.json").read_text())
                self.assertEqual(config.get("proposal_compression"), options.get("proposal_compression"))

    def test_fabric_local_and_mock_remote_require_the_same_explicit_controls(self):
        for mode in ENCODINGS:
            with self.subTest(mode=mode):
                self.check_adapter(mode)

    def check_adapter(self, mode):
        params = fabric.read(ROOT / "benchmark/parameters.delugi-n50.example.json")
        verifier = {"binary": "/fixture/node", "build_receipt": "/fixture/receipt"}
        plain = adapters.resolve(fabric.parameters(params), "delugi", 50, 100)
        self.assertNotIn("--proposal-compression", adapters.local_command(plain, verifier, self.tmp))
        params["node"]["protocol_options"]["delugi"]["proposal_compression"] = mode
        row = adapters.resolve(fabric.parameters(params), "delugi", 50, 100)
        self.assertEqual(row["effective"], dict(plain["effective"], proposal_compression=mode,
                                                proposal_compression_role="experimental"))
        args = adapters.local_command(row, verifier, self.tmp)
        self.assertEqual(args[args.index("--proposal-compression") + 1], mode)
        hosts = [dict(replica=i, artifact={"directory": "/fixture", "binary_sha256": "a"*64})
                 for i in range(50)]
        path = ROOT / spec.N50_MANIFEST
        with patch.object(spec, "validate_spec", return_value=(
                path, path.read_bytes(), json.loads(path.read_text()), self.tmp, [])), \
                patch.object(network, "verify_shared_delugi_build"), \
                patch.object(network, "archive_shared_delugi_build", return_value={}), \
                patch.object(remote, "DelugiDeployment"), \
                patch.object(remote.delugi, "run_trial", return_value={}) as trial:
            remote.run_delugi(row, {"hosts": hosts}, verifier, self.tmp / ("mock-" + mode),
                              network_mode="observed-wan-v1")
        self.assertEqual(trial.call_args.kwargs["proposal_compression"], mode)
        self.assertEqual(trial.call_args.kwargs["ordering_mode"], "recovery")
        del row["effective"]["proposal_compression"]
        with self.assertRaisesRegex(ValueError, "compression"):
            adapters.local_command(row, verifier, self.tmp)


def snapshot(i):
    # Two logical messages in one bundle. The proposal saves 45 B and a
    # partial retry writes five additional proposal bytes after measurement.
    stats = dict(logical_bytes=80, wire_bytes=35, written_bytes=40, proposals=1,
                 compressed=1, received_compressed=1, rejected_compressed=0)
    kind = {"PROPOSE": dict(messages=1, encoded_bytes=80)}
    layer = dict(enqueued_payload_bytes=67, payload_bytes_written=72, data_bytes_written=102,
                 enqueued_frames=1, acknowledged_frames=1, accepted_frames=1)
    peer = dict(layers={"OrderingBundle": layer}, outstanding_frames=0, ack_bytes_written=20,
                ack_bytes_read=20, retries=1, partial_frame_bytes_written=5, connection_failures=0)
    return dict(replica=i, **ENABLED, proposal_compression_stats=stats,
                protocol=dict(by_kind=kind, by_index={"4": dict(messages=2, encoded_bytes=100)}),
                transport=dict(peers={"1": peer}, data_bytes_read=102,
                               rejected_frames=0, queue_full_failures=0),
                measurement_start=dict(replica=i, **ENABLED, protocol_by_kind={},
                                       proposal_compression_stats=dict.fromkeys(stats, 0)),
                measurement_end=dict(replica=i, **ENABLED, protocol_by_kind=kind,
                                     proposal_compression_stats=dict(stats, written_bytes=20)))


class Evidence(unittest.TestCase):
    def setUp(self):
        self.snapshots = {i: snapshot(i) for i in range(4)}
        self.config = dict(addresses=list(range(4)), sustained={}, **ENABLED)

    def report(self):
        return network.proposal_report(self.config, self.snapshots)

    def test_accounting_separates_bundle_bytes_and_retries(self):
        traffic = network.aggregate_traffic(self.snapshots, None, **ENABLED)["total"]
        self.assertEqual(traffic["protocol_enqueued_bytes"], 400)
        self.assertEqual(traffic["proposal_enqueued_bytes_saved"], 180)
        self.assertEqual(traffic["bundle_enqueued_envelope_bytes"], 48)
        self.assertEqual(traffic["transport_enqueued_payload_bytes"], 268)
        counters = self.report()["proposal_compression_stats"]
        self.assertEqual(counters["measurement_window"]["written_bytes"], 80)
        self.assertEqual(counters["whole_run"]["written_bytes"], 160)
        self.assertEqual(counters["whole_run"]["wire_bytes"], 140)
        self.assertEqual(counters["whole_run"]["logical_bytes"], 320)
        self.snapshots[0]["proposal_compression_stats"]["wire_bytes"] += 1
        with self.assertRaisesRegex(AssertionError, "enqueue counters"):
            network.aggregate_traffic(self.snapshots, None, **ENABLED)

    def test_no_savings_is_valid_if_raw_fallback(self):
        snap = self.snapshots[0]["measurement_end"]
        snap["proposal_compression_stats"].update(compressed=0, wire_bytes=80)
        network.proposal_counters(snap, 0, "zstd-1")
        snap["proposal_compression_stats"]["compressed"] = 1
        with self.assertRaises(AssertionError):
            network.proposal_counters(snap, 0, "zstd-1")

    def test_codec_counters_and_different_rate_curves_stay_separate(self):
        rows = []
        for rate, mode in enumerate(ENCODINGS, 1):
            self.config["proposal_compression"] = mode
            for snap in self.snapshots.values():
                for state in (snap, snap["measurement_start"], snap["measurement_end"]):
                    state["proposal_compression"] = mode
            result = self.report()
            row = dict(protocol="delugi", nodes=4, rate=rate, case="healthy", duration_s=20,
                       status="passed", phase="coarse")
            sweep.check_controls(result, row, {"proposal_compression": mode})
            result["cohort"] = dict(scheduled=100, completed=100, window={"unique_completion_tps": 100})
            row.update(sweep.metrics(result, row))
            self.assertEqual(sweep.grouped([row])[0]["proposal_compression"], mode)
            self.assertEqual(row["proposal_whole_run_wire_bytes"], 140)
            self.assertIn(mode, campaign_plot._signature_label("delugi", [row]))
            for previous in rows:
                with self.assertRaisesRegex(ValueError, "cannot pool"):
                    sweep.grouped([previous, row])
                with self.assertRaisesRegex(ValueError, "differs"):
                    sweep.check_controls(result, row, {"proposal_compression": previous["proposal_compression"]})
            rows.append(row)
        self.snapshots[0]["measurement_start"]["proposal_compression"] = "poa-v1"
        with self.assertRaisesRegex(AssertionError, "differs"):
            self.report()

    def test_inconsistent_or_incomplete_members_and_boundaries_rejected(self):
        for change in [dict(written_bytes=34), dict(written_bytes=73), dict(logical_bytes=79),
                       dict(proposals=True), dict(received_compressed=-1), dict(compressed=2)]:
            self.snapshots[0] = snapshot(0)
            self.snapshots[0]["proposal_compression_stats"].update(change)
            with self.subTest(change=change), self.assertRaises(AssertionError):
                self.report()
        self.snapshots[0] = snapshot(0)
        for member in ("measurement_start", "measurement_end", None):
            snap = self.snapshots[0] if member is None else self.snapshots[0][member]
            for key in ("proposal_compression", "proposal_compression_stats"):
                value = snap.pop(key)
                with self.assertRaises(AssertionError):
                    self.report()
                snap[key] = value
        self.snapshots[0]["measurement_end"]["proposal_compression_stats"]["received_compressed"] += 1
        with self.assertRaisesRegex(AssertionError, "decreased"):
            self.report()
        del self.snapshots[0]
        with self.assertRaisesRegex(AssertionError, "every replica"):
            self.report()

    def test_json_replay_requires_matching_controls_and_separates_curves(self):
        row = dict(protocol="delugi", nodes=4, rate=100, case="healthy", duration_s=20,
                   status="passed", phase="coarse")
        sweep.check_controls({}, row, {})
        trial = self.report()
        trial["cohort"] = dict(scheduled=100, completed=100, window={"unique_completion_tps": 100})
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "manifest.json").write_text(json.dumps({"status": "passed", "trial": trial}))
            replay = sweep.local_result("delugi", tmp)
        sweep.check_controls(replay, row, ENABLED)
        for result, control in [(replay, {}), ({}, ENABLED)]:
            with self.assertRaises(ValueError):
                sweep.check_controls(result, row, control)
        metrics = dict(row, **sweep.metrics(replay, row))
        pooled = sweep.grouped([metrics])[0]
        self.assertEqual(pooled["proposal_measurement_window_written_bytes"], 80)
        self.assertEqual(pooled["proposal_whole_run_logical_bytes"], 320)
        parser = object.__new__(logs.LogParser)
        parser.rows = [metrics]
        self.assertIn("zstd-1, experimental", parser.result())
        self.assertIn("zstd-1, experimental", campaign_plot._signature_label("delugi", [metrics]))
        self.assertEqual(campaign_plot._signature_label("delugi", [row]), "")
        with self.assertRaisesRegex(ValueError, "different proposal encodings"):
            campaign_plot._signature_label("delugi", [metrics, dict(row, rate=200)])
        with self.assertRaisesRegex(ValueError, "cannot pool"):
            sweep.grouped([metrics, dict(row, goodput_tps=100)])
        replay["proposal_compression_stats"]["whole_run"]["written_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            sweep.check_controls(replay, row, ENABLED)


if __name__ == "__main__":
    unittest.main()
