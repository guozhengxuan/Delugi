"""Provenance selection must never silently follow the live working tree."""
import argparse
from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import spec_provenance as provenance


class SpecificationSelection(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.paper = self.root / "paper"
        (self.paper / "protocol").mkdir(parents=True)
        files = []
        for name in ("ordering", "dissemination"):
            path = "protocol/" + name + ".tex"
            data = (name + " reviewed source\n").encode()
            (self.paper / path).write_bytes(data)
            files.append({"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        self.spec = {"schema": 2, "review_status": "reviewed", "paper_repository": str(self.paper),
                     "client_date": "2026-10-19", "paper_head": "fixture", "files": files}
        self.manifest = self.root / "spec-selected.json"
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps(self.spec) + "\n")

    def archive(self):
        return provenance.archive_spec(self.manifest, self.root / "archive")

    def test_explicit_selection_required_and_source_override_available(self):
        parser = argparse.ArgumentParser()
        provenance.add_spec_arguments(parser)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args([])
        args = parser.parse_args(["--spec-snapshot", str(self.manifest), "--paper-repository", str(self.paper)])
        self.assertEqual(args.spec_snapshot, self.manifest)
        self.assertEqual(args.paper_repository, self.paper)

    def test_complete_verified_archive_preserves_manifest_and_sources(self):
        record = self.archive()
        archive = self.root / "archive"
        self.assertEqual((archive / record["archived_manifest"]).read_bytes(), self.manifest.read_bytes())
        self.assertEqual(record["manifest_sha256"], hashlib.sha256(self.manifest.read_bytes()).hexdigest())
        for entry in record["files"]:
            self.assertEqual((archive / "paper" / entry["path"]).read_bytes(), (self.paper / entry["path"]).read_bytes())
        provenance.verify_spec_unchanged(record)

    def test_historical_manifest_with_archived_paper_override(self):
        self.spec["schema"] = 1
        self.spec.pop("review_status")
        self.spec["paper_repository"] = "/missing/original/paper"
        self.save()
        record = provenance.archive_spec(self.manifest, self.root / "archive", self.paper)
        self.assertEqual(record["review_status"], "historical_snapshot")
        provenance.verify_spec_unchanged(record)

    def test_source_mismatch_does_not_refresh_pin_or_write_partial_archive(self):
        original = self.manifest.read_bytes()
        (self.paper / "protocol/dissemination.tex").write_text("unreviewed edits")
        with self.assertRaisesRegex(RuntimeError, "Specification changed"):
            self.archive()
        self.assertFalse((self.root / "archive").exists())
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_review_status_and_both_normative_sources_required(self):
        self.spec["review_status"] = "draft"
        self.save()
        with self.assertRaisesRegex(ValueError, "reviewed"):
            self.archive()
        self.spec["review_status"] = "reviewed"
        self.spec["files"].pop()
        self.save()
        with self.assertRaisesRegex(ValueError, "both ordering and dissemination"):
            self.archive()

    def test_duplicate_paths_size_mismatch_and_unsafe_paths_rejected(self):
        original = json.loads(json.dumps(self.spec))
        self.spec["files"].append(self.spec["files"][0])
        self.save()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.archive()
        for path in ("/tmp/source.tex", "../ordering.tex", "protocol/../ordering.tex", "protocol//ordering.tex", "protocol\\ordering.tex"):
            self.spec = json.loads(json.dumps(original))
            self.spec["files"][0]["path"] = path
            self.save()
            with self.assertRaises(ValueError):
                self.archive()
        self.spec = original
        self.spec["files"][0]["bytes"] += 1
        self.save()
        with self.assertRaisesRegex(RuntimeError, "Specification changed"):
            self.archive()

    def test_source_change_during_run_rejected(self):
        record = self.archive()
        (self.paper / "protocol/ordering.tex").write_text("concurrent edit")
        with self.assertRaisesRegex(RuntimeError, "Specification changed"):
            provenance.verify_spec_unchanged(record)

    def test_manifest_change_during_run_rejected_even_with_same_sources(self):
        record = self.archive()
        self.spec["client_date"] = "2026-10-20"
        self.save()
        with self.assertRaisesRegex(RuntimeError, "manifest changed"):
            provenance.verify_spec_unchanged(record)

    def test_no_implicit_latest_snapshot_selection(self):
        (self.root / "spec-2099-01-01.json").write_text(json.dumps({"schema": 999}))
        self.assertEqual(self.archive()["selected_manifest"], str(self.manifest.resolve()))

    def test_reviewed_october_manifest_pins_the_authorized_sources_and_claims(self):
        selected = json.loads((ROOT / "provenance/spec-2026-10-19.json").read_text())
        self.assertEqual(selected["review_status"], "reviewed")
        hashes = {entry["path"]: entry["sha256"] for entry in selected["files"]}
        self.assertEqual(hashes, {
            "protocol/ordering.tex": "c201812a71e1c233aa9ba6bb845a4947ae37c56f2342aa7b940bef91225de8c4",
            "protocol/dissemination.tex": "35743b5e009251d4ff7243d4527a76ee93cc58304b01505b92e66af434f7d825"})
        self.assertEqual(set(selected["claims"]["output_denominators"]), {"M_out", "U_out"})
        self.assertIn("empty fallback", selected["claims"]["input_readiness"])

    def test_live_runner_rejects_an_older_wire_protocol_before_archiving(self):
        with self.assertRaisesRegex(ValueError, "does not describe this binary"):
            provenance.archive_current_spec(self.manifest, self.root / "archive")
        self.assertFalse((self.root / "archive").exists())
        self.spec["wire_profile"] = provenance.CURRENT_WIRE_PROFILE
        self.save()
        current = provenance.archive_current_spec(self.manifest, self.root / "archive")
        self.assertEqual(current["wire_profile"], provenance.CURRENT_WIRE_PROFILE)

    def test_recovery_schedule_requires_its_own_pin_in_both_directions(self):
        selected = json.loads((ROOT / "provenance/spec-2026-12-12.json").read_text())
        self.assertEqual(selected["wire_profile"], provenance.RECOVERY_WIRE_PROFILE)
        self.assertEqual(selected["scheduling"]["profiles"], provenance.RECOVERY_MODES)
        hashes = {entry["path"]: entry["sha256"] for entry in selected["files"]}
        self.assertEqual(hashes["protocol/ordering.tex"],
                         "3f768e70b9eb89b444aefb6b4456891399c234d5ee3eec93db312f6581714b95")
        self.assertEqual(hashes["protocol/dissemination.tex"],
                         "bcd9426a248852e6e15fa0737ae8423890bc50168abfc76f3ab7e4665aac2357")
        for mode, exclusion in (("recovery_timers", "off"), ("recovery_strict", "strict"),
                                ("recovery", "strict_and_mixed")):
            self.spec["wire_profile"] = provenance.CURRENT_WIRE_PROFILE
            self.save()
            with self.assertRaisesRegex(ValueError, "does not describe this binary"):
                provenance.archive_current_spec(self.manifest, self.root / mode, ordering_mode=mode)
            self.assertFalse((self.root / mode).exists())
            self.spec["wire_profile"] = selected["wire_profile"]
            self.save()
            with self.assertRaisesRegex(ValueError, "does not describe this binary"):
                provenance.archive_current_spec(self.manifest, self.root / mode)
            record = provenance.archive_current_spec(self.manifest, self.root / mode, ordering_mode=mode)
            provenance.verify_spec_unchanged(record)
            schedule = provenance.scheduling_provenance({"ordering_mode": mode})
            self.assertEqual(schedule["wire_profile"], record["wire_profile"])
            self.assertEqual(schedule["exclusion"], exclusion)
            self.assertEqual(schedule["originating_prog"], "cutoff_paced")
            self.assertEqual(schedule["timer_multipliers"]["mute"], 2)
            self.assertIn("local completion", schedule["theorem_scope"])

    def test_revised_manuscript_pins_fixed_lag_and_the_complete_recovery_profile(self):
        selected = json.loads((ROOT / "provenance/spec-2026-12-17.json").read_text())
        previous = json.loads((ROOT / "provenance/spec-2026-12-12.json").read_text())
        pinned = {f["path"]: f["sha256"] for f in selected["files"]}
        self.assertTrue({"paper/main.tex", "paper/appendices/history-lag.tex"} <= set(pinned))
        changed = {f["path"] for f in previous["files"] if f["sha256"] != pinned[f["path"]]}
        self.assertEqual(changed, {"paper/sections/overview.tex", "paper/sections/ordering.tex",
                                   "paper/figures/pipeline.tex", "paper/appendices/full-proofs.tex"})
        self.assertIn("3f", selected["claims"]["ordered_recovery_distance"])
        self.assertEqual(selected["wire_profile"], previous["wire_profile"])
        self.assertEqual(provenance.PAPER_ORDERING_MODE, "recovery")
        self.spec.update(wire_profile=selected["wire_profile"], scheduling=selected["scheduling"])
        self.save()
        for mode in ("canonical", "recovery_timers", "recovery_strict"):
            with self.assertRaisesRegex(ValueError, "ordering mode"):
                provenance.archive_current_spec(self.manifest, self.root / mode, ordering_mode=mode)
            self.assertFalse((self.root / mode).exists())
        record = provenance.archive_current_spec(self.manifest, self.root / "full", ordering_mode="recovery")
        self.assertEqual(record["ordering"], {"wire_profile": provenance.RECOVERY_WIRE_PROFILE,
                         "history_lag": 3, "ordering_mode": "recovery", "exclusion": "strict_and_mixed"})
        for field, value in (("history_lag", 4), ("ordering_mode", "recovery_strict"),
                             ("profiles", {"recovery": "strict"})):
            self.spec["scheduling"] = {**selected["scheduling"], field: value}
            self.save()
            with self.assertRaisesRegex(ValueError, "history lag 3"):
                provenance.archive_current_spec(self.manifest, self.root / "invalid", ordering_mode="recovery")
            self.assertFalse((self.root / "invalid").exists())

    def test_four_ablation_cells_are_distinct_and_share_transport(self):
        modes = [provenance.scheduling_provenance({"ordering_mode": mode, "ordering_batch": bundled})
                 for mode in ("canonical", "progress") for bundled in (False, True)]
        self.assertEqual({mode["required_ablation_cell"] for mode in modes},
                         {"immediate/bundle-off", "immediate/bundle-on", "paced/bundle-off", "paced/bundle-on"})
        self.assertEqual(len({mode["transport"] for mode in modes}), 1)
        for mode in modes[2:]:
            self.assertIn("do not establish", mode["theorem_scope"])
        self.assertIsNone(provenance.scheduling_provenance({"ordering_mode": "barrier"})["required_ablation_cell"])
        cutoff = provenance.scheduling_provenance({"ordering_mode": "cutoff_paced"})
        self.assertEqual(cutoff["originating_prog"], "cutoff_paced")
        self.assertIsNone(cutoff["release_deadline_ms"])
        self.assertIsNone(cutoff["required_ablation_cell"])
        self.assertIn("implementation variant", cutoff["theorem_scope"])


if __name__ == "__main__":
    unittest.main()
