"""Check the original local and fixed-host campaign adapters without connecting."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import campaign_frontier
import native_campaign
import remote_native_test
import run_campaign


class NativeFastPath(unittest.TestCase):
    def test_explicit_switch_reaches_local_and_remote_plans(self):
        fixture = remote_native_test.NativePlacement()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        inventory = fixture.root / "inventory.json"
        inventory.write_text(json.dumps(native_campaign.inventory(fixture.publication("autobahn"),
                                                                  "autobahn", 4, "a" * 64)))
        case = {"protocol": "autobahn", "nodes": 4, "rate": 4, "bound_ms": 100,
                "added_delay_ms": 0, "fault": "none"}
        for enabled in (False, True):
            config = {"warmup_seconds": 0, "measurement_seconds": 1, "drain_seconds": 1,
                      "deadline_ms": 1000, "useful_transaction_bytes": 8,
                      "native_tuning": {"autobahn": {"use_fast_path": enabled, "fast_path_timeout_ms": 19}}}
            tuning, = campaign_frontier.tuning_options(config, "autobahn")
            self.assertIs(tuning["parameters"]["use_fast_path"], enabled)
            flag = "--fast-path" if enabled else "--no-fast-path"
            output = fixture.root / "result"
            self.assertIn(flag, run_campaign.adapter_command(case, config, output))
            config["remote_inventories"] = {"autobahn": {"4": str(inventory)}}
            command = run_campaign.adapter_command(case, config, output)
            self.assertIn(flag, command)
            command.remove("--execute")
            with patch.object(sys, "argv", command[1:]), contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(native_campaign.main(), 0)
            settings = json.loads(stream.getvalue())["plan"]["settings"]
            self.assertIs(settings["use_fast_path"], enabled)
            self.assertEqual(settings["fast_path_timeout_ms"], 19)
            self.assertFalse(output.exists())
            with self.assertRaisesRegex(ValueError, "fast path differs"):
                run_campaign.validate_result(case, config, {"settings": {"use_fast_path": not enabled}})

    def test_fixed_boolean_policy(self):
        for bad in ("false", None, 0, 1):
            config = {"native_tuning": {"autobahn": {"use_fast_path": bad}}}
            with self.assertRaisesRegex(ValueError, "must be a boolean"):
                campaign_frontier.tuning_options(config, "autobahn")
        with self.assertRaisesRegex(ValueError, "batching only"):
            campaign_frontier.tuning_options({"native_tuning_grid": {"autobahn": [{"use_fast_path": False}]}},
                                             "autobahn")
