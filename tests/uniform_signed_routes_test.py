"""Offline checks for signed local uniform replay, without opening sockets."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_moonshot_local as moonshot
import run_raptr_sustained as raptr
import uniform_signed_routes as routes


class SignedRoutesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.targets = [f"127.0.0.1:{8000+i}" for i in range(4)]
        self.listeners = [[self.targets[i] if i == j else f"127.0.0.1:{9000+10*i+j}"
                           for j in range(4)] for i in range(4)]
        self.proxy = Mock(addresses_by_source=self.listeners)
        self.enterContext(patch.object(routes.platform, "system", return_value="Darwin"))
        self.enterContext(patch.object(routes.uniform_replay, "start", return_value=self.proxy))
        self.finish = self.enterContext(patch.object(routes.uniform_replay, "finish",
                                                    return_value={"active_directed_paths": 6}))
        # Redirect the mocked Darwin compiler's scratch directory on Linux.
        temporary = tempfile.TemporaryDirectory
        self.enterContext(patch.object(routes.tempfile, "TemporaryDirectory",
                                       side_effect=lambda **kw: temporary(dir=self.directory)))
        self.compiler = self.enterContext(patch.object(routes.subprocess, "run",
            side_effect=lambda argv, **kw: Path(argv[-1]).write_bytes(b"mock Mach-O")))

    def test_flags_require_pair_supported_platform_and_four_replicas(self):
        self.assertIsNone(routes.network(10, None, None))
        with self.assertRaises(ValueError):
            raptr.execute(None, None, None, uniform_delay_ms=10)
        with self.assertRaises(ValueError):
            moonshot.run(None, None, {"nodes": 4}, uniform_egress_mbps=100)
        with self.assertRaises(ValueError):
            routes.network(10, 10, 100)
        with patch.object(routes.platform, "system", return_value="Linux"), self.assertRaises(ValueError):
            routes.network(4, 10, 100)
        self.compiler.assert_not_called()

    def start(self):
        path = self.directory / "config.json"
        path.write_text(json.dumps({"addresses": self.targets}))
        return routes.SignedRoutes(self.targets, routes.network(4, 10, 100), self.directory,
                                   [0, 2, 3], path, routes.sha256(path))

    def test_child_environment_scope_and_config_binding(self):
        replay = self.start()
        before = replay.config.read_bytes()
        base = {"NO_PROXY": "localhost"}
        with patch.object(routes.subprocess, "Popen") as launch:
            for i in range(4):  # Raptr starts 1, then stops it before arming.
                replay.popen(i)(["node"], env=base)
        self.assertEqual(base, {"NO_PROXY": "localhost"})
        origin = launch.call_args_list[2].kwargs["env"]
        self.assertEqual(origin["NO_PROXY"], "localhost")
        self.assertEqual(origin["DELUGI_BENCH_LOOPBACK_PEERS"], "8000=9020,8001=9021,8003=9023")
        self.assertTrue(Path(origin["DYLD_INSERT_LIBRARIES"]).is_file())
        self.assertEqual(replay.finish()["active_directed_paths"], 6)
        self.finish.assert_called_once_with(self.proxy, self.directory, [0, 2, 3])
        self.assertEqual(before, replay.config.read_bytes())
        self.assertFalse(replay.library.parent.exists())
        record = json.loads((self.directory / "routes.json").read_text())
        self.assertEqual(record["configuration_sha256"], routes.sha256(replay.config))
        self.assertEqual(record["active"], [0, 2, 3])

    def test_listener_collision_aborts_before_launch(self):
        self.listeners[0][1] = self.targets[3]
        with self.assertRaisesRegex(ValueError, "overlapping"):
            self.start()
        self.proxy.close.assert_called_once()
        self.assertFalse(any(self.directory.rglob("*.dylib")))

    def test_raptr_preserves_independent_configuration_and_silent_schedule(self):
        trial = self.directory / "trial"
        child = Mock()
        child.pause.return_value = {}
        child._leader.return_value = {"state": "T"}
        child.finish.return_value = {"cleanup": {"status": "completed", "remaining": []}}
        def spawn(_binary, _config, i, _trial, *, popen):
            popen(["node", str(i)], env={"NO_PROXY": "localhost"})
            return child
        self.enterContext(patch.multiple(raptr.native,
            archive_build=Mock(return_value=({}, {"executable": "mock"})),
            run_command=Mock(), Child=Mock(side_effect=spawn),
            unused_addresses=Mock(return_value=self.targets),
            wait_ready=Mock(return_value={i: {"ready_us": 0} for i in range(4)}),
            await_completion=Mock(return_value={}), verify_archive=Mock(return_value={}),
            validate_build=Mock()))
        with patch.object(raptr, "normalize", return_value={}), \
             patch.object(raptr, "bound_files", return_value={}), \
             patch.object(routes.subprocess, "Popen") as launch:
            result = raptr.execute(None, None, trial, case="silent-first-leader",
                                   uniform_delay_ms=10, uniform_egress_mbps=100)
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(launch.call_count, 4)
        child.pause.assert_called_once()
        self.assertEqual(result["pause"]["status"], "stopped_through_observation")
        self.finish.assert_called_once_with(self.proxy, trial, [0, 2, 3])
        self.assertEqual(result["routes_sha256"], routes.sha256(trial / "routes.json"))
        config = json.loads((trial / "config.json").read_text())
        self.assertEqual(config["addresses"], self.targets)
        self.assertEqual(config["delta_ms"], 100)

    def test_failure_preserves_moonshot_withheld_leader_and_cleans_routes(self):
        receipt = self.directory / "receipt"
        receipt.write_bytes(b"mock")
        trial = self.directory / "trial"
        settings = moonshot.controls(4, 10, 100, 100, 8, 100, 16, "silent-first-leader")

        def keygen(*_, env=None):
            self.assertNotIn("MOONSHOT_SIMPLEIT_DEALER", env)
            (trial / "keys").mkdir()
            for i in range(4):
                (trial / f"keys/node-{i}.json").touch(mode=0o600)
            return {"public_keys": [f"{i:064x}" for i in range(4)]}

        self.finish.side_effect = ValueError("incomplete proxy evidence")
        with patch.object(moonshot, "verify_receipt", return_value=({"cli": receipt}, {})), \
             patch.object(moonshot, "run_json_cli", side_effect=keygen), \
             patch.object(moonshot, "unused_addresses", return_value=self.targets), \
             patch.object(moonshot, "launch", side_effect=RuntimeError("mock launch failed")) as launch:
            with self.assertRaisesRegex(RuntimeError, "mock launch failed"):
                moonshot.run(receipt, trial, settings, uniform_delay_ms=10, uniform_egress_mbps=100)
        self.assertEqual(launch.call_args.args[2], 1)
        self.assertEqual(launch.call_args.kwargs["env"]["DELUGI_BENCH_LOOPBACK_PEERS"],
                         "8000=9010,8002=9012,8003=9013")
        self.finish.assert_called_once_with(self.proxy, trial, [1, 2, 3])
        self.assertFalse(any(self.directory.rglob("*.dylib")))
        report = json.loads((trial / "manifest.json").read_text())
        self.assertEqual(report["status"], "failed")
        self.assertIn("launch failed", report["error"])
        self.assertIn("incomplete proxy evidence", report["proxy_error"])
        self.assertEqual(report["controls"]["network"]["added_one_way_ms"], 10)
        self.assertEqual(report["controls"]["delta_ms"], 100)
