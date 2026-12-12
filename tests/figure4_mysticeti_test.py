"""Exercise native Mysticeti stream framing, omissions and prefix checks offline."""
import asyncio
from contextlib import ExitStack
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_mysticeti as run


class MysticetiFigure4(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def test_bidirectional_framing_and_schedule(self):
        omission = self.directory / "omission"
        run.prepare(omission, 1, 3, seed=91)
        proxy = SimpleNamespace(addresses_by_source=[["127.0.0.1:3100", "127.0.0.1:3101"]],
                                targets=[("127.0.0.1", 2100), ("127.0.0.1", 2101)],
                                egress=[object(), object()])
        with ExitStack() as stack:
            exp = run.Experiment(proxy, omission, stack)
            exp.start = 0
            ping = bytes(4) + b"12345678"
            block = struct.pack("<IQ", 1, 56) + bytes(56)
            message = len(block).to_bytes(4, "big") + block

            async def consume(reader, *args):
                data = b""
                while part := await reader.read(13):
                    data += part
                return data

            async def feed(direction):
                start = ((0xaeae).to_bytes(8, "big") if direction
                         else struct.pack(">QQQ", 0xfefe0001, 0, 1) + bytes(64))
                stream = asyncio.StreamReader()
                stream.feed_data(start + ping + 100 * message)
                stream.feed_eof()
                endpoints = {"sockname": ("127.0.0.1", 3101 if direction else 3300),
                             "peername": ("127.0.0.1", 3300 if direction else 2101)}
                writer = SimpleNamespace(get_extra_info=endpoints.get)
                received = await exp.wrap(consume)(stream, writer, 0, {}, proxy.egress[direction])
                self.assertEqual(received, start + ping + (99 + direction) * message)

            with patch.object(run, "time", SimpleNamespace(monotonic=lambda: 2)):
                asyncio.run(feed(0))
                asyncio.run(feed(1))
                for i in range(2, 20):
                    self.assertFalse(exp.record(i, 1, block))
            self.assertEqual(exp.stats["all"], 218)
            self.assertEqual(exp.errors, [])
        counts = run.verify(omission)
        self.assertEqual((counts["source"], counts["during"], counts["dropped"]), (100, 218, 1))

    def test_partial_prefix_and_cohort(self):
        start = dict(event="start", origin=0, count=3, useful_bytes=262, window_start_us=10,
                     window_end_us=1000010, observed_us=2000010)
        def entry(event, t, req, index):
            return dict(event=event, elapsed_us=t, request_id=req, origin=0, sequence=index,
                        origin_eligible=True)
        path = self.directory / "cohort-0.jsonl"
        rows = [start, entry("admitted", 20, "a", 0), entry("admitted", 30, "b", 1),
                entry("materialized", 40, "a", 0), entry("materialized", 50, "b", 1)]
        path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
        out = io.StringIO()
        count, full, stats = run.collect_origin(path, 0, 1, 1, csv.writer(out), rate=60)
        self.assertEqual(out.getvalue().splitlines(), ["0,10,30", "0,20,40", "0,,"])
        self.assertEqual(stats["completed"], 2)
        short = hashlib.sha256(b"a\n").hexdigest()
        self.assertEqual(run.check_prefix(self.directory, [count, 1], [full, short])["length"], 1)
        with self.assertRaises(ValueError):
            run.check_prefix(self.directory, [count, 1], [full, full])


if __name__ == "__main__":
    unittest.main()
