"""Unprivileged tests of the full 50-validator aggregate TCP shaper."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

TESTS = Path(__file__).resolve().parent
sys.path[:0] = [str(TESTS.parent / "scripts"), str(TESTS)]
import linux_egress as egress
import linux_netem as netem
import remote_native
from linux_egress_test import Kernel


def request(replica=0, protocol="autobahn"):
    ips = [f"10.231.0.{i + 1}" for i in range(50)]
    rows = remote_native.native.endpoints(protocol, ips)
    return {"action": "configure", "nonce": "ab" * 16, "interface": "eth0",
            "rate_mbps": 1000, "delay_ms": 0,
            "peers": [p for row in rows if row["replica"] != replica for p in row["peer"]],
            "local_ports": [p["port"] for p in rows[replica]["peer"]]}


class GigabitEgress(unittest.TestCase):
    def test_all_roles_and_acks_share_exactly_one_gigabit_per_sender(self):
        for protocol in ("simpleit-mempool", "autobahn", "autobahn-blips"):
            for replica in range(50):
                with self.subTest(protocol=protocol, replica=replica):
                    req = request(replica, protocol)
                    self.assertLess(len(json.dumps(req).encode()), netem.MAX_REQUEST_BYTES)
                    config = egress.validate_request(req)
                    self.assertEqual(len(config["peers"]), 147)
                    commands = egress.commands(config, 0x8000)
                    rate, = [row for row in commands if "1000mbit" in row]
                    self.assertEqual(rate[rate.index("rate") + 1], "1000mbit")
                    self.assertEqual(rate[rate.index("ceil") + 1], "1000mbit")
                    self.assertEqual(rate[rate.index("classid") + 1], "8000:10")
                    filters = [row for row in commands if "flower" in row]
                    self.assertEqual(len(filters), 294)
                    self.assertEqual(len({r[r.index("pref") + 1] for r in filters}), 294)
                    expected = set()
                    for i in range(50):
                        if i == replica:
                            continue
                        ip = f"10.231.0.{i + 1}/32"
                        for offset in (0, 1, 5):
                            expected.add((ip, "dst_port", 9000 + 6*i + offset))
                            expected.add((ip, "src_port", 9000 + 6*replica + offset))
                    actual = set()
                    for row in filters:
                        self.assertEqual(row[-2:], ["classid", "8000:10"])
                        self.assertEqual(row[row.index("ip_proto") + 1], "tcp")
                        key = "src_port" if "src_port" in row else "dst_port"
                        actual.add((row[row.index("dst_ip") + 1], key, int(row[row.index(key) + 1])))
                    self.assertEqual(actual, expected)

    def test_raw_endpoint_limit_filter_budget_and_rate_are_independent(self):
        req = request()
        with self.assertRaisesRegex(netem.NetemError, "endpoints"):
            egress.validate_request(dict(req, peers=req["peers"] + [req["peers"][0]]))
        with self.assertRaisesRegex(netem.NetemError, "rule bound"):
            egress.validate_request(dict(req, local_ports=list(range(12000, 12032))))
        with self.assertRaisesRegex(netem.NetemError, "rate_mbps"):
            egress.validate_request(dict(req, rate_mbps=1001))
        req["peers"][-1]["port"] = 22
        with self.assertRaisesRegex(netem.NetemError, "benchmark ports"):
            egress.validate_request(req)

    def test_fifty_node_install_and_owned_cleanup_with_filter_drift(self):
        req = request(49, "simpleit-mempool")
        clear = {"action": "clear", "nonce": req["nonce"]}
        with tempfile.TemporaryDirectory() as d:
            kernel = Kernel()
            controller = egress.Controller(Path(d) / "state", kernel.run)
            active = controller.dispatch(req)
            self.assertEqual(len(active["tree"]["filters"]), 294)
            self.assertFalse(active["calibrated"])
            last = kernel.filters.pop()
            with self.assertRaisesRegex(netem.NetemError, "cleanup refused"):
                controller.dispatch(clear)
            kernel.filters.append(last)
            last["packets"] = 8
            receipt = controller.dispatch(clear)["cleanup"]
            self.assertTrue(receipt["restored_default"])
            self.assertEqual(receipt["final_tree"]["filters"][-1]["packets"], 8)
            self.assertEqual(kernel.q, kernel.before)
            self.assertEqual(kernel.filters, [])
            self.assertEqual(kernel.classes, [])


if __name__ == "__main__":
    unittest.main()
