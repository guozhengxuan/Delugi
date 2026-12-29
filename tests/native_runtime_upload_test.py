"""Exercise the native runtime transfer and worker extractor locally, without SSH."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import deployment_prepare as prep
import moonshot_remote
import remote_native as native


class LocalConnection(prep.Connection):
    """Reuse the production upload implementation and run its commands locally."""
    def __init__(self):
        super().__init__({"python_executable": sys.executable})

    def command(self, arguments, **kwargs):
        return subprocess.run([arguments[0], "-I", "-B", *arguments[1:]], check=True, **kwargs)


class NativeRuntimeUpload(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.tar = self.base / "runtime.tar"
        self.connection = LocalConnection()

    def test_offline_replay_rejects_cpu_receipt_mutation(self):
        plan = dict(nonce="a"*32, defer_verification=True,
                    hosts=[dict(replica=0, budget=dict(affinity={"trial_vcpus": 8}))])
        prep.json_file(self.base/"plan.json", plan)
        observed = dict(event="deployment_resource_summary", nonce=plan["nonce"], exit_code=0,
                        owned_group_cleanup={"group_empty": True},
                        effective_budget={"affinity":{"samples": 35}})
        (self.base/"supervisor-0.log").write_text(json.dumps(observed)+"\n")
        result = dict(status="captured", nonce=plan["nonce"], plan_sha256=prep.sha(self.base/"plan.json"),
                      cleanup={"0":{}}, transfers={"0":{}}, cpu_resources={"0":observed})
        self.assertEqual(native.native_capture.load_plan(self.base, result, ()), plan)
        result["cpu_resources"][0]["effective_budget"]["affinity"]["samples"] += 1
        with self.assertRaisesRegex(ValueError, "CPU receipt"):
            native.native_capture.load_plan(self.base, result, ())

    def test_fresh_directories_reuse_one_authenticated_fleet_runtime(self):
        digest = native.archive_selected(prep.ROOT, native.RUNTIME_FILES, self.tar,
                                         "native-runtime")["sha256"]
        cache = self.base / f"delugi-runtime-{os.getuid()}" / f"{digest}.tar"

        def bootstrap(number):
            request = dict(host=self.connection.host, nonce=f"{number:032x}", plan_sha256="b"*64)
            root = self.base / ("delugi-native-" + request["nonce"])
            native.fleet_runtime(self.connection, root, request, upload, digest)
            self.assertEqual(prep.sha(root/"runtime.tar"), digest)
            self.assertEqual(prep.sha(root/"controller/scripts/remote_native.py"), prep.sha(native.__file__))
            return root

        with native.runtime_upload(self.tar) as upload, patch.object(
                self.connection, "command", wraps=self.connection.command) as commands:
            first = bootstrap(1)
            (first/"keys").mkdir()
            (first/"keys/secret").write_bytes(b"private")
            second = bootstrap(2)
            self.assertFalse((second/"keys").exists())
            self.assertEqual(sum("stdin" in call.kwargs for call in commands.call_args_list), 1)
            data = cache.read_bytes()
            cache.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            with self.assertRaises(subprocess.CalledProcessError):
                bootstrap(3)
            self.assertFalse((self.base/("delugi-native-" + f"{3:032x}")/"controller").exists())

    def test_reuse_one_gzip_across_native_and_moonshot_with_exact_verified_files(self):
        receipt = native.archive_selected(prep.ROOT, native.RUNTIME_FILES, self.tar, "native-runtime")
        first, second = self.base / "native", self.base / "moonshot"
        first.mkdir()
        request = {"host": self.connection.host, "nonce": "e" * 32, "plan_sha256": "a" * 64}
        with native.runtime_upload(self.tar) as upload:
            wire, size = upload
            self.assertEqual(size, receipt["bytes"])
            self.assertLess(wire.stat().st_size, size)
            native.install_runtime(self.connection, sys.executable, first, upload, receipt["sha256"])
            moonshot_remote.install(self.connection, second, request, upload, receipt["sha256"])
        self.assertFalse(wire.exists())
        self.assertEqual(prep.sha(self.tar), receipt["sha256"])
        for host in (first, second):
            self.assertEqual(prep.sha(host / "runtime.tar"), receipt["sha256"])
            self.assertFalse((host / "runtime.tar.gz").exists())
            for name in native.RUNTIME_FILES:
                self.assertEqual(prep.sha(host / "controller" / name), prep.sha(prep.ROOT / name))

    def test_reject_changed_size_or_digest_before_extracting_any_source(self):
        digest = native.archive_selected(prep.ROOT, ["scripts/remote_worker.py"], self.tar,
                                         "native-runtime")["sha256"]
        with native.runtime_upload(self.tar) as (wire, size):
            for offset, expected, error in ((-1, digest, b"oversized runtime archive"),
                                            (1, digest, b"short runtime archive"),
                                            (0, "0" * 64, b"archive hash mismatch")):
                with self.subTest(error=error):
                    root = self.base / str(offset)
                    root.mkdir()
                    with self.assertRaises(subprocess.CalledProcessError) as failed:
                        native.install_runtime(self.connection, sys.executable, root,
                                               (wire, size + offset), expected)
                    self.assertIn(error, failed.exception.stderr)
                    self.assertFalse((root / "controller/scripts").exists())

    def test_truncated_gzip_fails_and_temporary_copy_is_removed(self):
        self.tar.write_bytes(b"test" * 1024)
        root = self.base / "host"
        root.mkdir()
        with self.assertRaises(subprocess.CalledProcessError):
            with native.runtime_upload(self.tar) as (wire, size):
                wire.write_bytes(wire.read_bytes()[:-1])
                native.install_runtime(self.connection, sys.executable, root, (wire, size), prep.sha(self.tar))
        self.assertFalse(wire.exists())
        self.assertFalse((root / "controller").exists())


if __name__ == "__main__":
    unittest.main()
