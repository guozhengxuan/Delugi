"""Offline controller checks for the experimental threshold-lane Moonshot WAN profile."""
import copy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import moonshot_remote as remote
from moonshot_remote import local, native, prep


def members(n):
    return [f"{i + 1:064x}" for i in range(n)]


def hosts(n):
    return [dict(replica=i, advertised=f"10.231.0.{i+1}:8500", network_interface="eth0",
                 python_executable="/usr/bin/python3", binary=dict(path="/native/moonshot-node", sha256="a"*64))
            for i in range(n)]


def dealer(argv, **kwargs):
    # Stand-in for the controller-side CLI. The Rust suite covers the actual polynomial dealer.
    assert argv[1::2] == ["--lane-dealer", "--members"]
    order = json.loads(Path(argv[4]).read_bytes())
    folder = Path(argv[2])
    folder.mkdir(mode=0o700)
    public = folder / remote.PUBLIC
    prep.json_file(public, dict(schema=local.LANE_SCHEMA, members=sorted(order),
                                availability="a", quorum="q", fast="f"))
    public.chmod(0o600)
    for key in order:
        share = folder / f"threshold-{key}.json"
        prep.json_file(share, dict(schema=local.LANE_SCHEMA, signer=key,
                                  public_sha256=prep.sha(public), shares="fixture-secret"))
        share.chmod(0o600)
    return SimpleNamespace(stdout=json.dumps(dict(public_keys=order)))


class MoonshotRemoteLaneTest(unittest.TestCase):
    def test_lane_options_survive_collection_and_fail_on_drift(self):
        import moonshot_budget as mb
        options = dict(dissemination="simpleit", lane_batch_bytes=1048576, lane_delay_ms=0,
                       lane_verification_workers=3, lane_queue_capacity=4096)
        settings = local.controls(31, 50000, 45000, 5000, 25, 2000, **options)
        settings["lanes"].update(remote=True, public_sha256="a"*64)
        collected = mb.recorded_dissemination(settings)
        self.assertEqual(mb.recorded_dissemination(collected), options)
        for key in mb.LANE_LIMITS:
            dropped = copy.deepcopy(settings)
            del dropped["lanes"][key[5:]]
            with self.assertRaises(ValueError):
                mb.recorded_dissemination(dropped)
            with self.assertRaises(ValueError):
                mb.checked_dissemination(dict(
                    requested=dict(protocol_options={local.PROFILE: options}),
                    effective={**options, key: options[key] + 1}))
        for invalid in [dict(options, forward_interval_ms=10), dict(options, max_block_txs=100),
                        dict(options, dissemination="shared"), dict(options, lane_delay_ms=True)]:
            with self.assertRaises(ValueError):
                mb.dissemination(invalid)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.settings = local.controls(4, 4, 2000, 5000, 25, 2000, dissemination="simpleit")
        self.settings["lanes"]["remote"] = True
        self.settings["warmup_us"] = 1_000_000

    def test_warmed_n31_private_overlay_plan(self):
        import campaign_adapters
        cfg = json.loads((ROOT / "benchmark/configs/compact-campaign.example.json").read_bytes())
        cfg.update(protocols=[local.PROFILE], committees=[31], useful_transaction_bytes=25,
                   batching={"useful_bytes_target": None, "max_wait_ms": None},
                   proposal_budget={"useful_bytes": None, "max_payload_refs": None},
                   protocol_options={local.PROFILE: dict(dissemination="simpleit", lane_batch_bytes=65536,
                                                         lane_delay_ms=0, lane_verification_workers=3)},
                   duration=dict(warmup_s=15, measure_s=30, drain_s=5), total_honest_input_tps=[50000],
                   fault_cases=[])
        cfg["network"].update(added_one_way_delay_ms=0, validator_egress_mbps=1000)
        trial = campaign_adapters.resolve(cfg, local.PROFILE, 31, 50000, "healthy")
        publication = dict(protocol=local.PROFILE, build_recipe={}, pin={}, source_bundle_sha256="d"*64)
        fleet = hosts(31)
        with patch.object(remote.unified_publication, "bound_hosts", return_value=fleet):
            settings = remote.plan(trial, publication, "observed-wan-v1")["settings"]
            self.assertEqual(settings["warmup_us"], 15_000_000)
            self.assertEqual(settings["allocation"]["total_requests"], 2_250_000)
            self.assertEqual(settings["quorum"], 21)
            self.assertEqual(settings["lanes"]["verification_workers"], 3)
            self.assertIs(settings["lanes"]["remote"], True)
            for bad in ("127.0.0.1:8500", "192.0.2.1:8500", "10.231.0.3:8500", "10.231.0.1:0"):
                fleet[0]["advertised"] = bad
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    remote.plan(trial, publication, "observed-wan-v1")

    def test_dealer_requires_a_matching_unified_lane_release(self):
        binary, receipt = self.root / "moonshot-node", self.root / "unified-build.json"
        binary.write_bytes(b"dealer fixture")
        receipt.write_bytes(b"{}")
        binding = dict(binary=str(binary), build_receipt=str(receipt))
        record = dict(format=remote.unified_publication.artifacts.UNIFIED_FORMAT, profile="release",
                      compiled_features={"delugi-moonshot": ["simpleit-lanes"]},
                      artifacts={"moonshot-node": {"sha256": prep.sha(binary)}})
        with patch.object(local, "verify_receipt", return_value=({"cli": binary}, record)):
            path, identity = remote.checked_lane_dealer(binding)
            self.assertEqual((path, identity["binary_sha256"]), (binary, prep.sha(binary)))
            for bad in (None, dict(binding, binary=str(receipt)), dict(binding, binary="moonshot-node")):
                with self.assertRaises(ValueError):
                    remote.checked_lane_dealer(bad)
            record["compiled_features"].clear()
            with self.assertRaisesRegex(ValueError, "unified Moonshot dealer"):
                remote.checked_lane_dealer(binding)

    def test_dealer_distributes_only_own_share_and_scrubs_on_failure(self):
        binary = self.root / "moonshot-node"
        binary.write_bytes(b"dealer fixture")
        identity = dict(binary_sha256=prep.sha(binary))
        order = members(4)[::-1]
        for fail in (False, True):
            destinations = [[] for _ in order]
            output = self.root / f"out-{fail}"
            output.mkdir()

            def connect(i):
                def upload(path, target):
                    destinations[i].append(path)
                    self.assertEqual(target, f"/trial/keys/{path.name}")
                    if path.name != remote.PUBLIC:
                        self.assertEqual(json.loads(path.read_bytes())["signer"], order[i])
                        if fail and i == 1:
                            raise OSError("upload failure")
                return SimpleNamespace(upload=upload)
            args = (binary, identity, order, self.settings, output, Path("/trial"), hosts(4),
                    {i: connect(i) for i in range(4)})
            with patch.object(remote.subprocess, "run", dealer):
                if fail:
                    with self.assertRaisesRegex(RuntimeError, "upload failure"):
                        remote.distribute_lanes(*args)
                else:
                    bound = remote.distribute_lanes(*args)
                    self.assertEqual(bound["lanes"]["public_sha256"], prep.sha(output / "keys" / remote.PUBLIC))
            self.assertEqual(list((output / "keys").iterdir()), [output / "keys" / remote.PUBLIC])
            for i, paths in enumerate(destinations):
                self.assertEqual([p.name for p in paths], [remote.PUBLIC, f"threshold-{order[i]}.json"])
                self.assertFalse(any(p.parent.exists() for p in paths))

    def test_replica_replay_reconciles_signed_lane_archive_and_warmup(self):
        root = self.root
        keys = root / "keys"
        keys.mkdir()
        (keys / remote.PUBLIC).write_bytes(b"public fixture")
        public_hash = prep.sha(keys / remote.PUBLIC)
        self.settings["lanes"]["public_sha256"] = public_hash
        run_id = "af"*32
        ingress = local.write_ingress(root, run_id, self.settings)
        cfg = local.native_configuration(self.settings, root, run_id, members(4),
                                         [h["advertised"] for h in hosts(4)], ingress, relative_paths=True)
        prep.json_file(root / remote.CONFIG, cfg)
        self.assertEqual(cfg["nodes"][1]["key_path"], "keys/node-1.json")
        self.assertEqual(cfg["lanes"]["public_sha256"], public_hash)
        observer = root / "observer-1"
        observer.mkdir()
        epoch = 10**12
        arm = dict(run_id=run_id, epoch_us=epoch, measurement_end_us=epoch+2_000_000, freeze_us=epoch+7_000_000)
        prep.json_file(root / "arm.json", arm)
        start = dict(arm=arm, sha256=prep.sha(root / "arm.json"))
        prep.json_file(observer / "ready.json", dict(pid=42))
        prep.json_file(root / "process.json", dict(pid=42, nonce="test", binary_sha256="a"*64))
        (observer / "lanes.bin").write_bytes(b"fixture")
        (observer / "evidence.json").write_bytes(b"{}")
        phases = dict.fromkeys(("availability", "prepare"),
                               dict(sign=2, verify_share=4, combine=1, verify_certificate=1))
        metrics = dict(headers=1, cuts=1, expanded=2, votes=4, repairs=0, peak_queued=2, limit_drops=0,
                       unresolved_lookahead=0, batches=[dict(height=1, created_us=epoch+1_300_000,
                                                           certified_us=epoch+1_400_000, requests=2)],
                       crypto=dict(schema="autobahn-threshold-v1", signer=members(4)[1], phases=phases,
                                   public_sha256=public_hash), evidence_sha256=prep.sha(observer / "lanes.bin"))
        windows = {name: dict(target_us=t, sample_start_us=t, sample_end_us=t,
                              counters=dict(peers={}, data_bytes_read=t))
                   for name, t in zip(("before", "after", "after_shutdown"), (epoch, epoch+2_000_000, epoch+7_000_000))}
        reqs = [json.loads(line) for line in Path(ingress[1]["path"]).read_text().splitlines()]
        body = dict(observer=1, active=True, run_id=run_id, public_key=members(4)[1],
                    lane_metrics=metrics, finalized_us=epoch+7_000_100,
                    measurements=dict(admitted_us=[epoch+r["offset_us"] for r in reqs], traffic_windows=windows))
        prep.json_file(observer / "final.json", dict(body=body))
        row = dict(run_id=run_id, view=1, block_id="ef"*32, ordinal=0, request_ids=[r["request_id"] for r in reqs],
                   observed_us=epoch+1_800_000, commit_us=epoch+1_700_000, validated_proposal_us=epoch+1_500_000)
        (observer / "output.jsonl").write_text(json.dumps(row) + "\n")
        summary = dict(final_sha256=prep.sha(observer / "final.json"), output_sha256=prep.sha(observer / "output.jsonl"),
                       evidence_sha256=prep.sha(observer / "evidence.json"), blocks=1, unique_requests=2,
                       admitted=2, verified_proof_summaries=True)
        request = dict(protocol=local.PROFILE, settings=self.settings, host=hosts(4)[1], run_id=run_id,
                       action="verify", nonce="test", local_summary=True, expected_ready=dict(pid=42),
                       expected_arm=start, config_sha256=prep.sha(root / remote.CONFIG))
        verified = dict(run_id=run_id, verified_observers=[1], observers={"1": summary})
        with patch.object(native, "checked_root", return_value=root), patch.object(native, "check_artifacts"), \
                patch.object(native, "rpc", return_value=dict(state="finished", exit_code=0)), \
                patch.object(local, "run_json_cli", return_value=verified):
            result = remote.rpc(request)
            with self.assertRaisesRegex(ValueError, "replica-local"):
                remote.rpc(dict(request, local_summary=False))
            (root / remote.ARCHIVE).unlink()
            (observer / "lanes.bin").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "changed after replay"):
                remote.rpc(request)
        self.assertEqual(result["report"]["warmup"]["admitted"], 1)
        self.assertEqual(result["origin_stages"]["completed"], 1)
        self.assertEqual(result["traffic"]["lane_progress_at_cutoff"]["locally_certified"], 2)
        def check(record, signer=members(4)[1], warmup=1):
            remote.check_distribution_summary(self.settings, record["origin_stages"], record["traffic"],
                                              warmup_admitted=warmup, signer=signer, replay=record)
        check(result)
        with self.assertRaises(ValueError):
            check(result, warmup=0)
        with self.assertRaises(ValueError):
            check(result, signer=members(4)[0])
        for path, value in ((("lane_archive_sha256",), "00"*32), (("receipt", "unique_requests"), 3),
                            (("traffic", "lane_progress_at_cutoff", "locally_certified"), 3),
                            (("traffic", "lane_metrics", "limit_drops"), 1),
                            (("origin_stages", "simpleit_dissemination", "other_proposer"), 0)):
            altered = copy.deepcopy(result)
            target = altered
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                check(altered)
