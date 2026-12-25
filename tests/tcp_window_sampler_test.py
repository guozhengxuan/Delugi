import errno
import ipaddress
import json
from pathlib import Path
import socket
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import tcp_window_sampler as tcp


LOCAL, A, B = "10.23.0.1", "10.23.0.2", "10.23.0.3"


def record(src=LOCAL, dst=A, sport=40404, dport=13000, state=1, cwnd=10,
           rtt=500, queue=0, retrans=0):
    """A kernel inet_diag_msg fixture with an unrelated, padded attribute."""
    src, dst = (ipaddress.ip_address(x).packed for x in (src, dst))
    row = bytearray(72)
    row[0], row[1] = (2 if len(src) == 4 else 10), state
    struct.pack_into("!HH", row, 4, sport, dport)
    row[8:8 + len(src)], row[24:24 + len(dst)] = src, dst
    struct.pack_into("=II", row, 56, 123456, queue)
    info = bytearray(104)
    struct.pack_into("=I", info, 36, retrans)
    struct.pack_into("=I", info, 68, rtt)
    struct.pack_into("=I", info, 80, cwnd)
    return bytes(row) + struct.pack("=HHIHH", 5, 11, 42, 108, 2) + bytes(info)


def message(kind, body=b"", flags=2, seq=1):
    return struct.pack("=IHHII", len(body) + 16, kind, flags, seq, 0) + body


class Diagnostics(unittest.TestCase):
    def test_established_directions_scope_and_aggregate(self):
        m = tcp.Sampler([LOCAL], [A, B, "10.23.0.4"], ports=[13000, 13001])
        rows = [
            record(), record(dport=40405, sport=13001, cwnd=20, queue=30, rtt=200, retrans=1),
            record(dst=B, cwnd=40, queue=10, rtt=100),
            record(src=A), record(dst="10.23.0.5"), record(state=10),
            record(dport=22, sport=13001), record(sport=22), record(dport=15000),
        ]
        with patch.object(tcp, "_dump", side_effect=[rows, [], [], [], [record(cwnd=5)], []]):
            x = m.sample()
            self.assertEqual(x, dict(connections=3, active_peers=2, cwnd_segments_min=10,
                                     cwnd_segments_max=40, cwnd_segments_sum=70,
                                     tx_queue_bytes=40, rtt_us_sum=800, retrans_out_segments=1,
                                     queued_connections=2, queued_cwnd_segments_sum=60))
            empty = m.sample()
            self.assertIsNone(empty["cwnd_segments_min"])
            self.assertIsNone(empty["cwnd_segments_max"])
            self.assertEqual(empty["connections"], 0)
            m.sample()
        y = m.summary()
        self.assertEqual((y["samples"], y["nonempty_samples"], y["connection_samples"]), (3, 2, 4))
        self.assertEqual((y["cwnd_segments_min"], y["cwnd_segments_max"], y["cwnd_segments_sum"]),
                         (5, 40, 75))
        self.assertEqual((y["tx_queue_bytes_peak"], y["retrans_out_segments_peak"]), (40, 1))
        self.assertEqual(y["queued_connection_samples"], 2)
        self.assertEqual(y["queued_cwnd_segments_sum"], 60)
        self.assertEqual(y["per_peer"]["0"]["tx_queue_bytes_peak"], 30)
        self.assertEqual(y["per_peer"]["1"]["cwnd_segments_sum"], 40)
        self.assertIsNone(y["per_peer"]["2"]["cwnd_segments_max"])
        self.assertLess(len(json.dumps(x)), 500)
        self.assertNotIn("10.23.", json.dumps(y))
        y["per_peer"]["0"]["samples"] = 99
        self.assertEqual(m.summary()["per_peer"]["0"]["samples"], 3)

    def test_ipv6_mapped_addresses_and_missing_family(self):
        m = tcp.Sampler([LOCAL, "::1"], [A, "::2"])
        rows = [record("::ffff:" + LOCAL, "::ffff:" + A), record("::1", "::2")]
        absent = OSError(errno.EAFNOSUPPORT, "family unavailable")
        with patch.object(tcp, "_dump", side_effect=[[], rows, [record()], absent]):
            self.assertEqual(m.sample()["active_peers"], 2)
            with self.assertRaises(OSError):
                m.sample()
        self.assertEqual(m.summary()["samples"], 1)
        with patch.object(tcp, "_dump", side_effect=[[record()], absent]):
            self.assertEqual(tcp.Sampler([LOCAL], [A]).sample()["connections"], 1)

    def test_reject_invalid_scope(self):
        for invalid in (None, [], [A, A], [A, "::ffff:" + A], ["name"], ["0.0.0.0"],
                        ["224.0.0.1"], [4], ["fe80::1%1"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                tcp.Sampler([LOCAL], invalid)
        for ports in ([], [True], [0], [65536], [22], ["80"]):
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                tcp.Sampler([LOCAL], [A], ports)

    def test_invalid_tcp_info_discards_the_whole_tick(self):
        row = record()
        for bad in (row[:71], row[:72], row[:74], row[:-1],
                    row[:72] + struct.pack("=HH", 1, 2),
                    row[:72] + struct.pack("=HH", 4, 2)):
            m = tcp.Sampler([LOCAL], [A])
            with patch.object(tcp, "_dump", return_value=[row, bad]), self.assertRaises(OSError):
                m.sample()
            self.assertEqual(m.summary()["samples"], 0)
            self.assertEqual(m.summary()["per_peer"]["0"]["connection_samples"], 0)

    def test_netlink_framing_and_interruption(self):
        row = record()
        ok = message(20, row) + message(3, bytes(4))
        self.assertEqual(list(tcp._messages(ok)), [row, None])
        for bad in (b"x", ok[:-1], message(3, flags=0x12), message(3, seq=9), message(2),
                    message(2, struct.pack("=i", -errno.EPERM)), message(4)):
            with self.subTest(bad=bad[:16]), self.assertRaises(OSError):
                list(tcp._messages(bad))

    @unittest.skipUnless(sys.platform == "linux", "real TCP_INFO requires Linux")
    def test_unprivileged_loopback(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            address = listener.getsockname()
            m = tcp.Sampler([address[0]], [address[0]], ports=[address[1]])
            with socket.create_connection(address, timeout=2) as client, listener.accept()[0] as server:
                server.settimeout(2)
                client.sendall(b"test")
                self.assertEqual(server.recv(4, socket.MSG_WAITALL), b"test")
                tick = m.sample()
                self.assertEqual(tick["connections"], 2)
                self.assertGreater(tick["cwnd_segments_min"], 0)
                self.assertGreater(tick["rtt_us_sum"], 0)


if __name__ == "__main__":
    unittest.main()
