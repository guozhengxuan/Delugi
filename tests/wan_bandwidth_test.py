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
    streams = wan._streams(n) * (n - 1)
    cfg = request["options"]
    maximum = wan.maximum_payload_bytes(n, request["target_mbps"], cfg) // n // streams
    size = maximum // (cfg["warmup_s"] + cfg["measure_s"])
    return dict(replica=request["replica"], nonce=request["nonce"], start_unix_ns=123456789,
                max_abs_handshake_delta_ns=50_000_000,
                sent_bytes=[maximum] * streams, received_bytes=[maximum] * streams,
                received_window_bytes_by_second=[[size] * cfg["measure_s"] for _ in range(streams)])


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
            requests = [dict(options=cfg, target_mbps=10, ips=ips, nonce=nonce, replica=i,
                             interface="wg0") for i in range(4)]
            return await asyncio.wait_for(asyncio.gather(*(wan._worker(r) for r in requests)), 10)

        cfg = wan.settings({"measure_s": 1, "warmup_s": 1})
        ips = wan._addresses(hosts(), cfg["port"])
        nonce = "aa" * 16
        with patch.object(wan, "_socket", LocalSocket), patch.object(asyncio, "start_server", local_server):
            rows = asyncio.run(trial())
        summary, errors = wan._evaluate(rows, 4, 10, cfg, nonce)
        self.assertFalse(errors, errors)
        self.assertEqual(len(summary), 4)
        self.assertLessEqual(sum(sum(row["sent_bytes"]) for row in rows),
                             wan.maximum_payload_bytes(4, 10, cfg))
        self.assertEqual(len(listeners), 4)
        for address in listeners.values():
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(address)


if __name__ == "__main__":
    unittest.main()
