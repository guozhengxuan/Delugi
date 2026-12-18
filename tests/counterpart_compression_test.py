import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import counterpart_compression as probe


def reply(*rows):
    return SimpleNamespace(stdout=("\n".join([",".join(probe.HEADER), *rows]) + "\n").encode())


class CompressionReport(unittest.TestCase):
    def test_boundaries_order_and_byte_weighting(self):
        data = [("a/cut", b"x" * 100), ("a/cut", b"abc")]
        with patch.object(probe.subprocess, "run", return_value=reply(
                "0,100,50,zstd-1,1200,700", "1,3,3,raw,500,0")) as run:
            rows = list(probe.measure("probe", data))
        self.assertEqual(run.call_args.kwargs["input"],
                         struct.pack("<I", 100) + b"x" * 100 + struct.pack("<I", 3) + b"abc")
        total, = probe.summarize(rows)
        self.assertEqual(total["compressed"], 1)
        self.assertEqual(total["saved_percent"], round(5000/103, 3))
        self.assertEqual(total["median_decode_ns"], 700)
        self.assertEqual(total["median_encode_ns"], 850)

    def test_batch_bound_and_series_identity(self):
        with patch.object(probe, "MAX_BATCH", 6), patch.object(
                probe.subprocess, "run", return_value=reply("0,2,2,raw,3,0")) as run:
            rows = list(probe.measure("probe", [("a/vote", b"ab"), ("b/vote", b"ab")]))
        self.assertEqual(run.call_count, 2)
        self.assertEqual([r["series"] for r in probe.summarize(rows)], ["a/vote", "b/vote"])
        self.assertEqual(rows[0]["sha256"], rows[1]["sha256"])

    def test_truncated_extra_or_inconsistent_probe_results_fail(self):
        valid = "0,2,2,raw,3,0"
        for result in (reply(), reply(valid, valid), reply("0,2,3,zstd-1,5,4"),
                       reply("1,2,2,raw,0,0"), reply("0,2,1,raw,0,0"), reply("0,3,3,raw,0,0")):
            with self.subTest(result=result), patch.object(probe.subprocess, "run", return_value=result):
                with self.assertRaises(ValueError):
                    list(probe.measure("probe", [("sample/propose", b"ab")]))

    def test_regular_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root/"protocol"/"propose"
            folder.mkdir(parents=True)
            (folder/"b.bin").write_bytes(b"b")
            (folder/"a.bin").write_bytes(b"a")
            (folder/"ignore.txt").write_bytes(b"ignored")
            self.assertEqual(list(probe.samples(root)), [("protocol/propose", x) for x in (b"a", b"b")])
            (folder/"link.bin").symlink_to(folder/"a.bin")
            with self.assertRaises(ValueError):
                list(probe.samples(root))
            (folder/"link.bin").unlink()
            (folder/"empty.bin").touch()
            with self.assertRaises(ValueError):
                list(probe.samples(root))


if __name__ == "__main__":
    unittest.main()
