"""Offline lifecycle checks for the optional native Autobahn signature mode."""
import base64
from copy import deepcopy
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import remote_native as remote
import counterpart_artifacts as artifacts
import build_autobahn_counterpart
import autobahn_threshold as th
import autobahn as local
import autobahn_fault_evidence as fault
import sweep_results
import campaign_execute
import campaign_adapters
import campaign_plot

spec = importlib.util.spec_from_file_location("autobahn_output", ROOT/"core/autobahn/src/verify_output.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def member(index):
    return base64.b64encode(bytes([index]) * 32).decode()


def threshold_env(env):
    return {k for k in env if k.startswith(th.PREFIX)}


class ThresholdPlacement(unittest.TestCase):
    def test_reviewed_native_overlay_hashes(self):
        package = ROOT / "core/autobahn"
        metadata = json.loads((package / "PROFILES.json").read_bytes())
        for name, digest in metadata["threshold_authentication"]["source_sha256"].items():
            self.assertEqual(artifacts.digest(package / name), digest, name)
        for profile in ("normal", "blips"):
            item = metadata["profiles"][profile]
            files = {**item["base_files_before_port_overlays"], **item["recovery_overlays_sha256"],
                     **item["threshold_overlays_sha256"], **item["port_overlays_sha256"]}
            for name, digest in files.items():
                self.assertEqual(artifacts.digest(package / "profiles" / profile / name), digest, name)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        inherited = patch.dict(os.environ, {th.PREFIX+k: "stale" for k in ("PRIVATE", "PUBLIC", "METRICS")})
        inherited.start()
        self.addCleanup(inherited.stop)

    def dealer(self, argv, **kwargs):
        self.assertFalse(threshold_env(kwargs["env"]))
        self.assertEqual(argv[1], "threshold-keys")
        directory = Path(argv[-1])
        self.assertEqual(list(directory.iterdir()), [])
        self.assertFalse(directory.stat().st_mode & 0o077)
        names = json.loads(Path(argv[2]).read_bytes())["authorities"]
        public = {"schema": "autobahn-threshold-keys-v2", "members": sorted(th.authority(n) for n in names),
                  "availability": "aa", "quorum": "bb", "fast": "cc"}
        (directory / th.PUBLIC).write_text(json.dumps(public, indent=2)+"\n")
        for name in names:
            th.share(directory, name).write_text("private share fixture")
        self.assertEqual(th.public_hash(directory), hashlib.sha256((directory / th.PUBLIC).read_bytes()).hexdigest())
        return SimpleNamespace(stdout="")

    def counters(self, env, name, combines, *, try_fast=False):
        public = Path(env[th.PREFIX+"PUBLIC"])
        secret = Path(env[th.PREFIX+"PRIVATE"])
        self.assertEqual(secret, th.share(secret.parent, name))
        self.assertEqual(secret.stat().st_mode & 0o777, 0o600)
        self.assertEqual(secret.read_text(), "private share fixture")
        row = {"schema": "autobahn-threshold-v1", "public_sha256": th.public_hash(public.parent),
               "signer": th.authority(name), "phases": {p: dict.fromkeys(th.OPS, 0) for p in th.PHASES}}
        row["phases"]["availability"] = dict.fromkeys(th.OPS, 1)
        for phase in ("prepare", "confirm"):
            row["phases"][phase].update(sign=1, verify_share=1, verify_certificate=1, combine=int(combines))
        if try_fast:
            row["phases"]["fast"].update(sign=1, verify_share=1)
        Path(env[th.PREFIX+"METRICS"]).write_text(json.dumps(row))
        return row

    def verifier(self, argv, **kwargs):
        env = kwargs["env"]
        self.assertEqual(threshold_env(env), {th.PREFIX+"PUBLIC"})
        public = Path(env[th.PREFIX+"PUBLIC"])
        directory = Path(argv[-1]).parent
        self.assertEqual(public.parent, directory)
        self.assertTrue((directory / "committee.json").is_file())
        config = json.loads(Path(argv[argv.index("--config")+1]).read_bytes())
        ids = config["correct"] if "--verify-workload-archive" in argv else [int(Path(argv[-1]).stem.split("-")[1])]
        proof = {"schema": "autobahn-verified-output-v1", "profile": config["profile"],
                 "native_qc_binds_lane_tip_map": True, "threshold_public_sha256": th.public_hash(directory),
                 "signature_mode": th.mode(True), "qc_signer_identities_available": False,
                 "replicas": [{"id": i, "transactions": 0, "output_sha256": "0"*64, "complete_slots": 1,
                               "fast_slots": 0, "slow_slots": 1, "slot_cuts": ["e"*64]} for i in ids]}
        return SimpleNamespace(stdout=json.dumps(proof))

    def test_local_runner_uses_matching_shares_and_public_only_verification(self):
        profile = "autobahn-blips"
        bundle = {role: self.root/name for role, name in artifacts.UNIFIED_BINARIES[profile].items()}
        for path in bundle.values():
            path.touch()
        receipt = self.root/"receipt.json"
        receipt.touch()
        out = self.root/"trial"
        primaries = []

        def command(argv, **kwargs):
            if "--keygen" in argv:
                self.assertFalse(threshold_env(kwargs["env"]))
                folder = Path(argv[argv.index("--keygen")+1])
                folder.mkdir()
                for i in range(4):
                    (folder/f"key-{i}.json").write_text(json.dumps({"name": member(i), "secret": "fixture"}))
            elif "threshold-keys" in argv:
                return self.dealer(argv, **kwargs)
            else:
                return self.verifier(argv, **kwargs)

        def launch(argv, env, **kwargs):
            app = "--origin" in argv
            if app:
                self.assertFalse(threshold_env(env))
                counts = list(map(int, argv[argv.index("--planned-counts")+1].split(",")))
                index = int(argv[argv.index("--origin")+1])
                Path(argv[argv.index("--output")+1]).write_text(json.dumps({
                    "compact_receipt": local.native_receipts.Receipt(counts, 8).finish(),
                    "admitted_bits": bytes((counts[index]+7)//8).hex()}))
            else:
                observer = Path(env["BENCHMARK_OBSERVER_DIR"])
                observer.mkdir(parents=True, exist_ok=True)
                (observer/"io.json").write_text('{"window_written_bytes":0,"written_bytes":0}')
                if observer.name == "primary":
                    index = int(argv[-1])
                    primaries.append(index)
                    name = json.loads((out/f"keys/key-{index}.json").read_bytes())["name"]
                    self.counters(env, name, index == 0)
                else:
                    self.assertFalse(threshold_env(env))
            return SimpleNamespace(pid=123, poll=lambda: 0 if app else None, wait=lambda **kw: 0,
                                   terminate=lambda: None)

        args = ["autobahn.py", "--threshold-signatures", "--disruption-artifact", "--silent-first-leader", "--no-fast-path",
                "--counterpart-receipt", str(receipt), "--output", str(out), "--cohort-observer", "compact"]
        stamp = {"format": artifacts.UNIFIED_FORMAT, "lock_sha256": "f"*64}
        with patch.object(sys, "argv", args), patch.object(artifacts, "verify_receipt", return_value=(bundle, stamp)), \
                patch.object(local, "allocate_base", return_value=9000), patch.object(subprocess, "run", side_effect=command), \
                patch.object(subprocess, "Popen", side_effect=launch), patch.object(local.time, "sleep"), \
                patch.object(local.time, "clock_gettime_ns", side_effect=[0, 100*10**9]), patch.object(local.os, "kill"), \
                patch.object(local.network_delay, "configure_from_environment"), redirect_stdout(io.StringIO()):
            local.network_delay.configure_from_environment.return_value = None
            code = local.main()
        manifest = json.loads((out/"manifest.json").read_bytes())
        self.assertEqual(code, 0, manifest.get("error"))
        self.assertEqual(primaries, [0, 2, 3])
        self.assertFalse((out/"keys").exists())
        self.assertEqual({p.name for p in out.rglob("threshold-*.json")}, {th.PUBLIC, th.METRICS})
        self.assertTrue(manifest["native_qc_binds_lane_tip_map"])
        self.assertIs(manifest["use_fast_path"], False)
        self.assertIs(manifest["effective_parameters"]["use_fast_path"], False)
        params = json.loads((out/"parameters.json").read_bytes())
        self.assertIs(params["use_fast_path"], False)
        self.assertIs(params["use_optimistic_tips"], True)
        self.assertEqual(manifest["signature_mode"], "threshold-bls-v2")
        self.assertIs(manifest["qc_signer_identities_available"], False)
        self.assertEqual(manifest["threshold_metrics"]["phases"]["confirm"]["combine"], 1)
        self.assertFalse(manifest["finite_delivery_observation"]["all_correct_delivered_transactions"])

    def test_remote_per_host_separation_and_transferred_proof_binding(self):
        for profile in ("autobahn", "autobahn-blips"):
            out = self.root/profile
            out.mkdir()
            ceremony = out/"ceremony"
            ceremony.mkdir()
            roles = remote.unified.recipe(profile)["binaries"]
            cfg = remote.native.settings({"threshold_signatures": True, "faulty": [1],
                                          "case": "silent-first-leader"}, 4, profile)
            keys = iter(range(4))

            def command(argv, **kwargs):
                if argv[1] == "threshold-keys":
                    return self.dealer(argv, **kwargs)
                Path(argv[-1]).write_text(json.dumps({"name": member(next(keys))}))
                return SimpleNamespace(stdout="")

            fixtures = remote.native.generate(profile, ceremony, [f"10.0.0.{i+1}" for i in range(4)],
                                              roles, cfg, "test", run=command)
            result = {"configuration_archives": {}, "hosts": {}}
            archives = {}
            for i, files in enumerate(fixtures):
                name = json.loads((ceremony/f"fixture/key-{i}.json").read_bytes())["name"]
                secret = th.share(ceremony/"fixture/threshold-private", name)
                self.assertEqual([path for path in files if path.parent.name == "threshold-private"], [secret])
                result["configuration_archives"][str(i)] = {
                    "authority": name, "threshold_public_sha256": th.public_hash(ceremony/"fixture")}
                if i == 1:
                    continue
                host = out/f"host-{i}"
                for path in files:
                    destination = host/path.relative_to(ceremony)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(path.read_bytes())
                    destination.chmod(0o600)
                primary, worker = remote.native.launches(profile, host, i, roles, cfg, sys.executable, 1)
                self.assertFalse(threshold_env(remote.native.child_environment(profile, worker[2])))
                self.counters(remote.native.child_environment(profile, primary[2]), name, i == 0, try_fast=True)
                counters = remote.proofs.capture_threshold(host, i)
                (host/"ledger.json").write_text("{}")
                with patch.object(subprocess, "run", side_effect=self.verifier):
                    row = remote.proofs.verify_autobahn(host, i, cfg, profile, "autobahn-node")
                result["hosts"][i] = {"result": {"threshold_metrics": counters, "native_output": row}}
                archives[i] = SimpleNamespace(ledgers={i: {"native_evidence": {"sha256": row["journal_sha256"]},
                    "native_receipt": {"output_count": 0, "output_sha256": "0"*64}}})
                evidence = list(remote.runtime_evidence.selected_files(host))
                self.assertIn("observer/threshold-public.json", evidence)
                self.assertFalse(any("private" in path or "key-" in path for path in evidence))
            remote.proofs.reconcile(out, profile, cfg, archives, result)
            self.assertEqual(result["native_cut_agreement"]["common_slots"], 1)
            changed = deepcopy(result)
            changed["hosts"][2]["result"]["native_output"]["proof"]["replicas"][0]["slot_cuts"] = ["f"*64]
            with self.assertRaisesRegex(ValueError, "conflicting native cuts at slot 1"):
                remote.proofs.reconcile(out, profile, cfg, archives, changed)
            self.assertEqual(result["threshold_metrics"]["phases"]["confirm"]["combine"], 1)
            self.assertEqual(result["signature_mode"], "threshold-bls-v2")
            self.assertIs(result["native_qc_binds_lane_tip_map"], True)
            self.assertIs(result["use_fast_path"], True)
            self.assertIs(result["qc_signer_identities_available"], False)
            changed = deepcopy(result)
            changed["hosts"][0]["result"]["native_output"]["proof"]["signature_mode"] = "ed25519"
            with self.assertRaisesRegex(ValueError, "signature mode"):
                remote.proofs.reconcile(out, profile, cfg, archives, changed)
            changed = deepcopy(result)
            changed["hosts"][0]["result"]["native_output"]["proof"]["replicas"][0].update(fast_slots=1, slow_slots=0)
            with self.assertRaisesRegex(ValueError, "disabled fast path"):
                remote.proofs.reconcile(out, profile, dict(cfg, use_fast_path=False), archives, changed)
            (out/"host-0/observer"/th.PUBLIC).write_text("{}")
            with self.assertRaisesRegex(ValueError, "public file"):
                remote.proofs.reconcile(out, profile, cfg, archives, result)

    def test_fast_path_policy_and_phase_evidence(self):
        parser = local.argument_parser()
        for variant in ([], ["--disruption-artifact"]):
            self.assertIs(parser.parse_args(variant).use_fast_path, True)
            self.assertIs(parser.parse_args(variant + ["--fast-path"]).use_fast_path, True)
            self.assertIs(parser.parse_args(variant + ["--no-fast-path"]).use_fast_path, False)
        slow = [{"complete_slots": 2, "slow_slots": 2, "fast_slots": 0}]
        mixed = [{"complete_slots": 2, "slow_slots": 1, "fast_slots": 1}]
        phases = {phase: dict.fromkeys(th.OPS, int(phase != "fast")) for phase in th.PHASES}
        th.check_fast_path(slow, False, phases)
        th.check_fast_path(mixed, True)  # native Ed25519
        with self.assertRaisesRegex(ValueError, "disabled fast path"):
            th.check_fast_path(mixed, False)
        with self.assertRaisesRegex(ValueError, "fast sign"):
            th.check_fast_path(slow, True, phases)
        for phase in ("prepare", "confirm"):
            for op in th.OPS:
                missing = deepcopy(phases)
                missing[phase][op] = 0
                with self.assertRaisesRegex(ValueError, phase+" "+op):
                    th.check_fast_path(slow, False, missing)
        phases["fast"].update(sign=1, verify_share=1)
        th.check_fast_path(slow, True, phases)  # every grace period may expire
        with self.assertRaisesRegex(ValueError, "fast combine"):
            th.check_fast_path(mixed, True, phases)
        phases["fast"] = dict.fromkeys(th.OPS, 1)
        th.check_fast_path(mixed, True, phases)
        with self.assertRaisesRegex(ValueError, "fast threshold operations"):
            th.check_fast_path(slow, False, phases)
        for bad in (dict(slow[0], slow_slots=0), dict(slow[0], fast_slots=False), {"complete_slots": 2}):
            with self.assertRaisesRegex(ValueError, "slot counts"):
                th.check_fast_path([bad], False)

    def test_rejects_legacy_downgrade_and_missing_consensus_counters(self):
        for profile in ("autobahn", "autobahn-blips"):
            self.assertIs(remote.native.settings({}, 4, profile)["threshold_signatures"], False)
            with self.assertRaises(ValueError):
                remote.native.settings({"threshold_signatures": "false"}, 4, profile)
        self.assertFalse(local.argument_parser().parse_args([]).threshold_signatures)
        th.check_proof({"native_qc_binds_lane_tip_map": False}, None)
        with self.assertRaises(ValueError):
            th.check_proof({"native_qc_binds_lane_tip_map": False}, "e"*64)
        raw = {"signer": th.authority(member(0)), "public_sha256": "c"*64,
               "phases": {p: dict.fromkeys(th.OPS, 1) for p in th.PHASES}}
        for operation in th.OPS:
            changed = deepcopy(raw)
            for phase in ("prepare", "fast", "confirm"):
                changed["phases"][phase][operation] = 0
            with self.assertRaisesRegex(ValueError, operation):
                th.summarize({0: changed}, [{"id": 0, "complete_slots": 1}], "c"*64)
            changed = deepcopy(raw)
            changed["phases"]["availability"][operation] = 0
            with self.assertRaisesRegex(ValueError, "availability " + operation):
                th.summarize({0: changed}, [{"id": 0, "complete_slots": 1, "transactions": 1}], "c"*64)

    def test_listener_panics_are_fatal_even_when_process_survives(self):
        log = self.root / "primary-0.log"
        for error in (b"thread 'tokio-runtime-worker' panicked at receiver.rs:51",
                      b"Failed to bind TCP port"):
            log.write_bytes(b"Booted\n" + error + b"\nCommitted B123\n")
            with self.assertRaisesRegex(RuntimeError, "primary-0.log"):
                th.check_validator_logs([log])
        log.write_text("Booted\nTimeout reached for slot 1\nCommitted B123\n")
        th.check_validator_logs([log])

    def test_reserves_non_ephemeral_native_listener_range(self):
        with patch.object(local.socket, "socket") as factory:
            held = []
            start = local.allocate_base(300, held)
            self.assertGreaterEqual(start, 12000)
            self.assertLess(start + 299, 30000)
            self.assertEqual(len(held), 300)
            self.assertEqual([args.args[0] for args in factory.return_value.bind.call_args_list],
                             [("0.0.0.0", port) for port in range(start, start + 300)])
            factory.return_value.close.assert_not_called()

    def test_config_is_enforced_on_local_remote_and_replay(self):
        from run_sweep import parameters
        settings = json.loads((ROOT/"benchmark/configs/sweep.parameters.json").read_bytes())
        for profile in ("autobahn", "autobahn-blips"):
            options = settings["node"]["protocol_options"][profile]
            for enabled in (True, False):
                options["threshold_signatures"] = enabled
                trial = campaign_adapters.resolve(parameters(settings), profile, 4, 100)
                self.assertEqual(trial["effective"]["signature_mode"], th.mode(enabled))
                args = campaign_adapters.local_command(trial, {"source_build_receipt":"r"}, self.root)
                self.assertEqual("--threshold-signatures" in args, enabled)
                self.assertIs(campaign_execute.native_settings(trial)["threshold_signatures"], enabled)
            options["threshold_signatures"] = 1
            with self.assertRaisesRegex(ValueError, "boolean"):
                campaign_adapters.resolve(parameters(settings), profile, 4, 100)
            options.pop("threshold_signatures")
        with self.assertRaisesRegex(ValueError, "signature mode"):
            sweep_results.check_authentication({}, True)
        counter = {"signer": th.authority(member(0)), "public_sha256": "c"*64,
                   "phases": {p: dict.fromkeys(th.OPS, 1) for p in th.PHASES}}
        result = {"signature_mode": th.mode(True), "native_qc_binds_lane_tip_map": True,
                  "qc_signer_identities_available": False,
                  "threshold_public_sha256": "c"*64, "threshold_metrics": th.summarize(
                      {"0": counter}, [{"id": "0", "complete_slots": 1}], "c"*64)}
        sweep_results.check_authentication(result, True)
        dual = dict(result, signature_mode="ed25519+threshold-bls-v1")
        del dual["qc_signer_identities_available"]
        with self.assertRaisesRegex(ValueError, "signature mode"):
            sweep_results.check_authentication(dual, True)
        sweep_results.check_authentication(dual, True, recorded_mode=dual["signature_mode"])
        with self.assertRaisesRegex(ValueError, "signature mode"):
            sweep_results.check_authentication(dual, False, recorded_mode=dual["signature_mode"])
        with self.assertRaisesRegex(ValueError, "cannot identify"):
            sweep_results.check_authentication(dict(result, qc_signer_identities_available=True), True)
        for profile in ("autobahn", "autobahn-blips"):
            rows = [dict(r, protocol=profile, status="completed") for r in (result, dual)]
            self.assertIn("compact BLS", campaign_plot._signature_label(profile, rows[:1]))
            self.assertIn("+ threshold BLS", campaign_plot._signature_label(profile, rows[1:]))
            with self.assertRaisesRegex(ValueError, "different signature modes"):
                campaign_plot._signature_label(profile, rows)
        result["threshold_metrics"]["totals"]["sign"] += 1
        with self.assertRaisesRegex(ValueError, "summary changed"):
            sweep_results.check_authentication(result, True)

    def test_embedded_checker_rejects_wrong_mode_or_private_environment(self):
        directory = self.root
        ledger = directory/"ledger-0.json"
        ledger.write_text("{}")
        args = ("ledger", "native", ledger, json.dumps(
            {"directory": str(directory), "correct": [0], "profile": "autobahn"}))
        (directory/th.PUBLIC).write_text('{"schema":"autobahn-threshold-keys-v2"}')
        with self.assertRaisesRegex(ValueError, "only public"):
            checker.main(*args)
        with patch.dict(os.environ, th.verifier_environment(directory, False), clear=True), \
                self.assertRaisesRegex(ValueError, "verification mode"):
            checker.main(*args)
        def one_verified_slot(*args, slot_values, **kwargs):
            slot_values[1] = (0, 'a' * 64)
            return {"id": 0, "complete_slots": 1}, []
        with patch.dict(os.environ, th.verifier_environment(directory, True), clear=True), \
                patch.object(checker, "replay", side_effect=one_verified_slot), redirect_stdout(io.StringIO()) as output:
            checker.main(*args)
            th.check_proof(json.loads(output.getvalue()), th.public_hash(directory))

    def test_embedded_projection_distinguishes_signer_lists_and_compact_qcs(self):
        ledger = self.root / "ledger-0.json"
        ledger.write_text(json.dumps({"native_ordered_headers": [], "requests": [], "cohort_observer": "compact",
            "contiguous_headers_materialized": 0, "payload_blocked_headers": 0,
            "compact_receipt": {"output_sha256": hashlib.sha256(b"").hexdigest(), "output_count": 0,
                                "useful_bytes": 1, "batch_checkpoints": []}}))
        config = json.dumps({"directory": str(self.root), "correct": [0], "profile": "autobahn"})
        for version, mode in ((1, "ed25519+threshold-bls-v1"), (2, "threshold-bls-v2")):
            (self.root/th.PUBLIC).write_text(json.dumps({"schema": f"autobahn-threshold-keys-v{version}"}))
            with patch.dict(os.environ, th.verifier_environment(self.root, True), clear=True), \
                    patch.object(subprocess, "run") as run, redirect_stdout(io.StringIO()) as output:
                signers = "threshold" if version == 2 else "alice,bob,carol"
                run.return_value.stdout = f"C 1 {'a'*64}\nS 1 2 slow {signers}\n"
                checker.main("ledger", "verifier", ledger, config)
                proof = json.loads(output.getvalue())
                self.assertEqual(run.call_args.args[0][-1], "--project-cuts")
                self.assertEqual(proof["replicas"][0]["slot_cuts"], ["a"*64])
                self.assertEqual(proof["signature_mode"], mode)
                self.assertEqual(proof["qc_signer_identities_available"], version == 1)
                self.assertEqual(proof["replicas"][0]["first_slot"]["signers"],
                                 None if version == 2 else signers.split(","))
                run.return_value.stdout = "S 1 2 slow " + ("alice,bob,carol" if version == 2 else "threshold")
                with self.assertRaisesRegex(ValueError, "signer projection"):
                    checker.main("ledger", "verifier", ledger, config)
                run.return_value.stdout = ""
                with self.assertRaisesRegex(ValueError, "missing typed slot"):
                    checker.main("ledger", "verifier", ledger, config)

    def test_remote_checks_all_overlapping_cuts(self):
        rows = [{"id": i, "complete_slots": n, "slot_cuts": ["b"*64]*n}
                for i,n in enumerate([1,3,2])]
        self.assertEqual(th.check_slot_cuts(rows, range(3)),
                         {"verified": True, "common_slots": 1, "longest_prefix": 3})
        rows[2]["slot_cuts"][-1] = "c"*64
        with self.assertRaisesRegex(ValueError, "conflicting native cuts at slot 2"):
            th.check_slot_cuts(rows, range(3))
        # The replica-local controller bypasses full-archive reconcile().
        import replica_evidence
        result = {"hosts": {i: {"result": {"native_output": {"proof": {"replicas": [
            dict(row, fast_slots=0, slow_slots=row["complete_slots"])]}}}} for i, row in enumerate(rows)}}
        with self.assertRaisesRegex(ValueError, "conflicting native cuts at slot 2"):
            replica_evidence.native_finish(result, "autobahn", {"correct": [0, 1, 2]}, "trial", {},
                                           [{"binding": {"committee": "c"*64}}]*3)
        for bad in (None, ["b"*64], ["b"*64, "x"*64]):
            rows[2]["slot_cuts"] = bad
            with self.assertRaisesRegex(ValueError, "invalid native cut projection"):
                th.check_slot_cuts(rows, range(3))

    def test_archive_compares_empty_cuts_across_views_and_unequal_prefixes(self):
        # The shortest replica stops before slot 2. The other two replicas
        # must still agree on its cut even when no transactions were emitted.
        empty = {"native_ordered_headers": [], "requests": [], "cohort_observer": "compact",
                 "contiguous_headers_materialized": 0, "payload_blocked_headers": 0,
                 "compact_receipt": {"output_sha256": hashlib.sha256(b"").hexdigest(),
                                     "output_count": 0, "useful_bytes": 1, "batch_checkpoints": []}}
        for i in range(3):
            (self.root / f"ledger-{i}.json").write_text(json.dumps(empty))
        (self.root/th.PUBLIC).write_text('{"schema":"autobahn-threshold-keys-v2"}')
        path = self.root / "typed-archive.json"
        first = f"C 1 {'a'*64}\nS 1 1 fast threshold\n"
        second = f"C 2 {'b'*64}\nS 2 1 fast threshold\n"
        for profile in ("autobahn", "autobahn-blips"):
            index = {"schema": "autobahn-native-output-v1", "profile": profile,
                     "committee_sha256": "c"*64, "correct": [0, 1, 2]}
            path.write_text(json.dumps(index))
            config = json.dumps(dict(index, directory=str(self.root)))
            def replay(last):
                with patch.dict(os.environ, th.verifier_environment(self.root, True), clear=True), \
                        patch.object(subprocess, "run") as run, redirect_stdout(io.StringIO()):
                    run.side_effect = [SimpleNamespace(stdout=x) for x in (first, first+second, first+last)]
                    checker.main("archive", "verifier", path, config)
                    self.assertTrue(all(call.args[0][-1] == "--project-cuts" for call in run.call_args_list))
            replay(second.replace("2 1 fast", "2 2 slow"))
            with self.assertRaisesRegex(ValueError, "conflicting native cuts at slot 2 on replicas 1 and 2"):
                replay(f"C 2 {'d'*64}\nS 2 2 fast threshold\n")
            with self.assertRaisesRegex(ValueError, "missing native cut"):
                replay("S 2 2 fast threshold\n")
            with self.assertRaisesRegex(ValueError, "invalid native cut"):
                replay(second.replace("C 2", "C 3"))

    def test_pause_report_does_not_attribute_compact_qcs_to_specific_signers(self):
        (self.root/"committee.json").write_text(json.dumps({"authorities": {member(i): {} for i in range(4)}}))
        (self.root/"keys").mkdir()
        (self.root/"keys/key-1.json").write_text(json.dumps({"name": member(2)}))
        (self.root/"ledger-0.json").write_text('{"requests":[]}')
        (self.root/"primary-0.log").write_text("Timeout reached for slot 5, view 1\n")
        primary = self.root/"observer-0/primary"
        primary.mkdir(parents=True)
        (primary/"slots.jsonl").write_text("".join(json.dumps({"event":"complete", "slot": s, "ordered_us": t})+"\n"
                                                 for s,t in [(1,11), (5,24)]))
        marks = {"paused_us": 10, "resumed_us": 20}
        for compact in (False, True):
            during = "threshold" if compact else th.authority(member(0))
            after = "threshold" if compact else th.authority(member(2))
            with patch.object(subprocess, "run") as run:
                run.return_value.stdout = f"S 1 2 slow {during}\nS 5 2 slow {after}\n"
                data = fault.summarize(self.root, "verifier", "autobahn", [0], 1, marks, compact_qc=compact)
            row = data["replicas"][0]
            self.assertEqual(row["first_postresume_qc"][0]["slot"], 5)
            self.assertEqual(row["first_verified_slow_qc_during_pause"][0]["slot"], 1)
            timed_out = row["first_postresume_qc_for_timed_out_paused_leader_slot"][0]
            self.assertIs(timed_out["signed_by_resumed_node"], None if compact else True)
            for name in ("first_view_change_without_paused_initial_leader",
                         "first_verified_slow_qc_during_pause_without_paused_signer",
                         "first_postresume_qc_with_paused_signer"):
                if compact:
                    self.assertIsNone(row[name])
                else:
                    self.assertTrue(row[name])
            gaps = sweep_results._gaps({"fault_recovery_evidence": data}, {})
            self.assertEqual(gaps["max_first_postresume_qc_ms"], None if compact else .004)


@unittest.skipUnless(os.environ.get("AUTOBAHN_THRESHOLD_RUN") and os.environ.get("AUTOBAHN_BUILD_RECEIPT"),
                     "requires both profiles' signed threshold sweep and matching unified build")
class NativeProofReplay(unittest.TestCase):
    def test_profile_exports_reuse_the_verified_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            for profile in ("autobahn", "autobahn-blips"):
                out = Path(tmp) / profile
                build_autobahn_counterpart.build(profile, out, unified_receipt=os.environ["AUTOBAHN_BUILD_RECEIPT"])
                binaries, record = artifacts.verify_receipt(out / "build-receipt.json", profile)
                self.assertEqual(record["format"], artifacts.UNIFIED_FORMAT)
                self.assertEqual(set(binaries), set(artifacts.UNIFIED_BINARIES[profile]))

    def test_phase_and_lane_cut_are_authenticated_in_real_commits(self):
        """Use copies of actual bincode records. Never modify retained evidence."""
        root = Path(os.environ["AUTOBAHN_THRESHOLD_RUN"])
        receipt = Path(os.environ["AUTOBAHN_BUILD_RECEIPT"])
        state = json.loads((root / "state.json").read_bytes())
        self.assertEqual(state["status"], "completed")
        profiles = set()
        for row in state["rows"]:
            profile = row["protocol"]
            if profile not in ("autobahn", "autobahn-blips"):
                continue
            profiles.add(profile)
            directory = root/"trials"/row["trial_id"]/"trial"
            binary = artifacts.verify_receipt(receipt, profile)[0]["verifier"]
            env = th.verifier_environment(directory, True)
            proof = next(directory.glob("observer-*/proofs/slot-1.bin")).read_bytes()
            # Fixed-width bincode commit, slot/view, QC digest, and one tagged
            # 96-byte combined BLS signature. The lane map follows immediately.
            tag, slot, view, phase = struct.unpack_from("<IQQ32xB", proof)
            self.assertEqual((tag, slot), (2, 1))
            self.assertIn(phase, (3, 4))
            proof_start = struct.calcsize("<IQQ32x")
            pos = proof_start + 97
            lanes, name_len = struct.unpack_from("<QQ", proof, pos)
            self.assertGreater(lanes, 0)
            self.assertLessEqual(lanes, row["nodes"])
            tip_position = pos + 16 + name_len
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "slot-1.bin"
                def replay(data):
                    path.write_bytes(data)
                    return subprocess.run([binary, directory/"committee.json", tmp], env=env,
                                          capture_output=True, timeout=30)
                good = replay(proof)
                self.assertEqual(good.returncode, 0, good.stderr)
                label = "fast" if phase == 3 else "slow"
                self.assertIn(f"S 1 {view} {label} threshold".encode(), good.stdout.splitlines())
                changed_phase = bytearray(proof)
                changed_phase[proof_start] = 4 if phase == 3 else 3
                changed_tip = bytearray(proof)
                changed_tip[tip_position] ^= 1
                changed_signature = bytearray(proof)
                # Flip the compressed point sign while retaining a decodable G2 point.
                changed_signature[proof_start + 1] ^= 0x20
                stripped = proof[:proof_start] + b"\x00" + proof[pos:]
                for data in (changed_phase, changed_tip, changed_signature, stripped):
                    run = replay(data)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn(b"invalid native threshold commit", run.stderr)
        self.assertEqual(profiles, {"autobahn", "autobahn-blips"})


if __name__ == "__main__":
    unittest.main()
