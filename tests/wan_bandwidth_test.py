import asyncio
import copy
import json
from pathlib import Path
import socket
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import wan_bandwidth as wan


def hosts(n=4):
    return [dict(replica=i, ssh=f"root@node-{i}", advertised=f"10.231.0.{i + 1}:9000",
                 network_interface="dgw123456789012", control_port=9001) for i in range(n)]


def fixture(request):
    n = len(request["ips"])
    cfg = request["options"]
    budget = wan.maximum_payload_bytes(n, request["target_mbps"], cfg) // n
    sent, received = wan._allowances(n, request["replica"], budget, request.get("regions"))
    seconds = cfg["warmup_s"] + cfg["measure_s"]
    return dict(replica=request["replica"], nonce=request["nonce"], start_unix_ns=123456789,
                max_abs_handshake_delta_ns=50_000_000,
                sent_bytes=sent, received_bytes=received,
                received_window_bytes_by_second=[[size // seconds] * cfg["measure_s"] for size in received],
                **({"regions": request["regions"]} if "regions" in request else {}))


class FakeConnection:
    def __init__(self, host):
        self.replica = host["replica"]

    def python(self):
        return "/usr/bin/python3"

    def command(self, args, **kwargs):
        request = json.loads(kwargs["input"])
        assert self.replica == request["replica"]
        assert args[:4] == [self.python(), "-I", "-B", "-c"]
        assert kwargs["timeout"] == wan.timeout_s(request["options"])
        return SimpleNamespace(stdout=json.dumps(fixture(request)))


class QualificationTests(unittest.TestCase):
    def test_31_host_500_mbps_private_and_public_probe(self):
        regions = ["frankfurt"] * 7 + [f"other-{i // 6}" for i in range(24)]
        fleet = [dict(h, region=r) for h, r in zip(hosts(31), regions)]
        report = wan.qualify(fleet, 500, options=dict(warmup_s=1, measure_s=3),
                             connection_factory=FakeConnection, private_intra_region=True)
        wan.verify_pass(report)
        self.assertEqual(report["measured_streams"], 930)
        self.assertEqual(report["maximum_payload_bytes"], 7_750_000_000)
        self.assertEqual(report["options"]["minimum_percent"], 80)
        for summary in report["hosts"]:
            self.assertAlmostEqual(summary["out_payload_mbps"], 495, places=3)
            self.assertGreaterEqual(summary["in_payload_mbps"], 400)

    def regional_report(self, regions):
        fleet = [dict(h, region=r) for h, r in zip(hosts(len(regions)), regions)]
        return wan.qualify(fleet[::-1], 1000, connection_factory=FakeConnection, private_intra_region=True)

    def test_n50_private_paths_keep_one_percent_and_cannot_inflate_public_capacity(self):
        regions = [f"region-{i // 10}" for i in range(50)]
        report = self.regional_report(regions)
        wan.verify_pass(report)
        self.assertEqual(report["regions"], regions)
        self.assertEqual(report["measured_streams"], 2450)
        self.assertEqual(report["maximum_payload_bytes"], 43_750_000_000)
        self.assertLessEqual(report["received_payload_bytes_including_warmup_and_drain"], 43_750_000_000)
        self.assertAlmostEqual(report["measured_private_payload_bytes"] / 625_000_000, 0.5, places=4)
        self.assertAlmostEqual(report["measured_payload_bytes"] / 625_000_000, 49.5, places=4)
        for i, summary in enumerate(report["hosts"]):
            self.assertAlmostEqual(summary["out_payload_mbps"], 990, places=3)
            self.assertAlmostEqual(summary["in_payload_mbps"], 990, places=3)
            self.assertAlmostEqual(summary["private_in_payload_mbps"], 10, places=3)
            self.assertAlmostEqual(summary["private_out_payload_mbps"], 10, places=3)
            sent = report["workers"][i]["sent_bytes"]
            self.assertEqual(sent.count(8_750_000 // 9), 9)
            self.assertEqual(sent.count(866_250_000 // 40), 40)

    def test_threshold_checks_cross_region_only_but_requires_all_private_streams(self):
        regions = ["a", "a", "b", "b"]
        report = self.regional_report(regions)
        rows = report["workers"]
        local = wan._streams(4)
        for window in rows[0]["received_window_bytes_by_second"][local:]:
            window[:] = [8_281_250] * 5  # 795 Mbps received across 12 public streams.
        summary, errors = wan._evaluate(rows, 4, 1000, report["options"], report["nonce"], regions)
        self.assertEqual(summary[0]["in_payload_mbps"], 795)
        self.assertGreater(summary[0]["in_payload_mbps"] + summary[0]["private_in_payload_mbps"], 800)
        self.assertEqual(errors, ["replica 0 in payload below threshold or stalled"])
        rows[0]["received_window_bytes_by_second"][0] = [0] * 5
        self.assertIn("missing measured payload 1 to 0",
                      wan._evaluate(rows, 4, 1000, report["options"], report["nonce"], regions)[1])

    def test_asymmetric_flows_use_the_source_budget_and_check_saved_evidence(self):
        regions = ["a", "a", "b", "b", "c", "c", "d", "d", "e"]
        report = self.regional_report(regions)
        wan.verify_pass(report)
        self.assertAlmostEqual(report["hosts"][-1]["out_payload_mbps"], 1000, places=3)
        self.assertEqual(report["hosts"][-1]["private_out_payload_bytes"], 0)
        limit = 866_250_000 // (7 * wan._streams(len(regions)))
        self.assertEqual(report["workers"][-1]["received_bytes"][0], limit)
        self.assertEqual(report["workers"][0]["sent_bytes"][-1], limit)
        self.assertNotEqual(report["workers"][-1]["sent_bytes"][0], limit)
        for change in (lambda r: r.pop("regions"),
                       lambda r: r["regions"].reverse(),
                       lambda r: r["workers"][0]["regions"].pop(),
                       lambda r: r.update(measured_private_payload_bytes=0),
                       lambda r: r["workers"][0]["sent_bytes"].__setitem__(0, limit)):
            altered = copy.deepcopy(report)
            change(altered)
            with self.assertRaises(ValueError):
                wan.verify_pass(altered)

    def test_single_path_type_and_legacy_preserve_whole_mesh_measurements(self):
        for regions in (["a"] * 4, ["a", "b", "c", "d"]):
            report = self.regional_report(regions)
            wan.verify_pass(report)
            self.assertNotIn("regions", report)
            self.assertAlmostEqual(report["hosts"][0]["out_payload_mbps"], 1000, places=3)
        with self.assertRaisesRegex(ValueError, "region"):
            wan.qualify(hosts(), 1000, private_intra_region=True, connection_factory=FakeConnection)

    def test_n50_bytes_all_directions_and_balance(self):
        report = wan.qualify(hosts(50)[::-1], 1000, connection_factory=FakeConnection)
        wan.verify_pass(report)
        self.assertTrue(report["passed"], report["errors"])
        self.assertEqual(report["maximum_payload_bytes"], 43_750_000_000)
        self.assertEqual(report["streams_per_directed_pair"], 1)
        self.assertEqual(report["required_streams"], 2450)
        self.assertEqual(report["measured_streams"], report["required_streams"])
        self.assertEqual(report["measured_payload_bytes"],
                         sum(h["out_payload_bytes"] for h in report["hosts"]))
        self.assertLessEqual(report["received_payload_bytes_including_warmup_and_drain"],
                             report["maximum_payload_bytes"])
        self.assertEqual(len(report["hosts"]), 50)
        self.assertEqual(len(report["workers"]), 50)
        self.assertEqual(len(report["workers"][12]["sent_bytes"]), 49)
        for host in report["hosts"]:
            self.assertAlmostEqual(host["out_payload_mbps"], 1000, places=3)
            self.assertAlmostEqual(host["in_payload_mbps"], 1000, places=3)

    def test_recompute_goodput_before_accepting_saved_verdict(self):
        report = wan.qualify(hosts(), 1000, connection_factory=FakeConnection)
        wan.verify_pass(report)
        report["workers"][1]["received_window_bytes_by_second"][0] = [0]*5
        with self.assertRaisesRegex(ValueError, "reconciliation"):
            wan.verify_pass(report)

    def test_invalid_settings_and_placement_are_local_failures(self):
        for opts in ({"minimum_percent": 0}, {"measure_s": 90}, {"warmup_s": True},
                     {"port": 22}, {"port": 9000}, {"port": 9001}, {"other": False}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                wan.qualify(hosts(), 1000, options=opts, connection_factory=None)
        for changes in ({"replica": 1}, {"ssh": "root@node-1"}, {"network_interface": ""},
                        {"advertised": "8.8.8.8:8100"}, {"advertised": "10.231.0.2:8100"}):
            h = hosts()
            h[0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                wan.qualify(h, 1000, connection_factory=None)
        for n, target in ((3, 100), (51, 1000), (50, 0), (50, 1001), (4, True)):
            with self.assertRaises(ValueError):
                wan.maximum_payload_bytes(n, target)

    def test_one_slow_sender_fails_even_when_all_receivers_pass(self):
        cfg = wan.settings()
        report = wan.qualify(hosts(50), 1000, connection_factory=FakeConnection)
        rows = report["workers"]
        for row in rows[1:]:
            # Remove payload from source 0 on all destinations. Each receiver
            # loses only about one percent, but 0 delivers just 50% of target.
            row["received_window_bytes_by_second"][0] = [1_275_510] * 5
        summary, errors = wan._evaluate(rows, 50, 1000, cfg, report["nonce"])
        self.assertEqual(len(errors), 1)
        self.assertIn("replica 0 out", errors[0])
        self.assertLess(summary[0]["out_payload_mbps"], 510)
        self.assertTrue(all(h["in_payload_mbps"] >= 970 for h in summary))

    def test_worker_will_not_bind_to_an_arbitrary_public_endpoint(self):
        request = dict(options={}, target_mbps=1000, replica=0, nonce="ab" * 16,
                       ips=["10.0.0.1", "10.0.0.2", "1.1.1.1", "10.0.0.3"], interface="wg0")
        with patch.object(wan, "_socket") as sock, self.assertRaisesRegex(ValueError, "private"):
            asyncio.run(wan._worker(request))
        sock.assert_not_called()

    def test_reject_stale_inconsistent_missing_or_stalled_receipts(self):
        cfg = wan.settings()
        report = wan.qualify(hosts(), 1000, connection_factory=FakeConnection)
        self.assertTrue(report["passed"])
        for change in (lambda r: r.update(nonce="wrong"), lambda r: r.update(start_unix_ns=42),
                       lambda r: r.update(max_abs_handshake_delta_ns=600_000_000),
                       lambda r: r["sent_bytes"].pop(), lambda r: r["sent_bytes"].__setitem__(3, 0),
                       lambda r: r["received_bytes"].__setitem__(1, 1 << 40),
                       lambda r: r["received_window_bytes_by_second"].__setitem__(0, [0] * 5),
                       lambda r: [w.__setitem__(0, 0) for w in r["received_window_bytes_by_second"]]):
            rows = copy.deepcopy(report["workers"])
            change(rows[-1])
            self.assertTrue(wan._evaluate(rows, 4, 1000, cfg, report["nonce"])[1])

    def test_parallel_fanout_waits_for_failures_without_logging_commands(self):
        barrier = threading.Barrier(4, timeout=3)

        class Fault(FakeConnection):
            def command(self, args, **kwargs):
                barrier.wait()
                if self.replica == 1:
                    raise TimeoutError("SSH private arguments")
                return super().command(args, **kwargs)
        report = wan.qualify(hosts(), 1000, connection_factory=Fault)
        self.assertFalse(report["passed"])
        self.assertEqual(report["workers"][1]["error"], "TimeoutError")
        self.assertIsNone(report["measured_payload_bytes"])
        self.assertIsNone(report["measured_streams"])
        self.assertEqual(len(report["errors"]), 1)
        self.assertNotIn("SSH private arguments", json.dumps(report))

    def test_loopback_all_workers(self):
        self._loopback(None)

    def test_loopback_private_and_public_streams(self):
        self._loopback(["a", "a", "b", "b"])

    def _loopback(self, regions):
        # A Mac has only one loopback address by default. Simulate four overlay
        # addresses with four ephemeral ports on 127.0.0.1, without SSH, root,
        # external networking or interface changes. The actual TCP handshake,
        # scheduling, sender, receiver, byte reconciliation and cleanup run.
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", 0))
            except PermissionError:
                self.skipTest("sandbox does not permit loopback")
        listeners, sources = {}, {}
        actual_start_server = asyncio.start_server

        class LocalSocket(socket.socket):
            def __init__(self, interface):
                super().__init__(socket.AF_INET, socket.SOCK_STREAM)
                self.setblocking(False)

            def bind(self, address):
                ip, port = address
                super().bind(("127.0.0.1", 0))
                if port:
                    listeners[ip] = self.getsockname()
                else:
                    sources[self.getsockname()] = ip

            def connect(self, address):
                super().connect(listeners[address[0]])

        def local_server(accept, **kwargs):
            def connected(reader, writer):
                source = writer.get_extra_info("peername")
                original = writer.get_extra_info
                writer.get_extra_info = lambda k: (sources[source], 0) if k == "peername" else original(k)
                accept(reader, writer)
            return actual_start_server(connected, **kwargs)

        async def trial():
            requests = [dict(options=cfg, target_mbps=10, ips=ips, nonce=nonce, replica=i, regions=regions,
                             interface="wg0") for i in range(4)]
            return await asyncio.wait_for(asyncio.gather(*(wan._worker(r) for r in requests)), 10)

        cfg = wan.settings({"measure_s": 1, "warmup_s": 1})
        ips = wan._addresses(hosts(), cfg["port"])
        nonce = "aa" * 16
        with patch.object(wan, "_socket", LocalSocket), patch.object(asyncio, "start_server", local_server):
            rows = asyncio.run(trial())
        summary, errors = wan._evaluate(rows, 4, 10, cfg, nonce, regions)
        self.assertFalse(errors, errors)
        self.assertEqual(len(summary), 4)
        if regions:
            for row in summary:
                self.assertGreater(row["private_in_payload_bytes"], 0)
                self.assertLessEqual(row["private_in_payload_bytes"], 25_000)
        self.assertLessEqual(sum(sum(row["sent_bytes"]) for row in rows),
                             wan.maximum_payload_bytes(4, 10, cfg))
        self.assertEqual(len(listeners), 4)
        for address in listeners.values():
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(address)


if __name__ == "__main__":
    unittest.main()
