"""Synthetic ELF fixtures exercise publication and installation without SSH or a cloud account."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import remote_native as remote
import unified_publication as unified


class UnifiedPublication(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.build = self.root / "release"
        self.build.mkdir()
        self.receipt = self.build / "unified-build.json"
        builder = unified.builder
        self.sources = builder.inputs()
        self.record = {
            "format": unified.artifacts.UNIFIED_FORMAT, "status": "built", "profile": "release",
            "lock_sha256": unified.prep.sha(unified.prep.ROOT / builder.LOCK),
            "sources": self.sources, "compiled_features": {}, "artifacts": {},
            "command": ["cargo", "build", "--locked", "--release", "--target-dir", "/private/builder"],
            "rustc": f"rustc {builder.RUST}\nrelease: {builder.RUST}\nhost: {unified.TARGET}\n",
            "upstream_raptr": builder.RAPTR_ARCHIVE_SHA, "dev_package_profiles": builder.DEV_PACKAGE_PROFILES,
            "environment": {"RUSTFLAGS": "--cfg tokio_unstable", "CFLAGS": "sensitive local option"},
        }
        self.record["compiled_features"]["delugi-moonshot"] = ["simpleit-lanes"]
        for profile in unified.PROVENANCE:
            for name in unified.recipe(profile)["binaries"].values():
                path = self.build / name
                header = bytearray(64)
                header[:7] = b"\x7fELF\x02\x01\x01"
                header[16:20] = b"\x03\x00\x3e\x00"
                path.write_bytes(header + name.encode())
                path.chmod(0o700)
                self.record["compiled_features"][name] = ["benchmark"]
                self.record["artifacts"][name] = {
                    "file": name, "bytes": path.stat().st_size, "sha256": unified.prep.sha(path)}
        self.receipt.write_text(json.dumps(self.record))
        for name in ("key", "known"):
            (self.build / name).write_text("excluded local file")
        self.inventory = {"schema": 1, "hosts": [{
            "replica": i, "ssh": f"user@host-{i}", "identity_file": str(self.build / "key"),
            "known_hosts_file": str(self.build / "known"), "python_executable": sys.executable,
            "advertised": f"10.0.0.{i+1}:9000", "control_port": 9001,
            "budget": {"enforcement": "dedicated_host", "cpus": [0], "memory_bytes": 2**30}
        } for i in range(4)]}

    def package(self, profile):
        return unified.package(self.receipt, profile, self.root / f"{profile}.tar")

    def publish(self, profile, packed=None):
        packed = packed or self.package(profile)

        class FixtureConnection:
            def __init__(self, host):
                self.uploads = []

            def prepare(self, nonce, digest):
                self.nonce, self.sha = nonce, digest

            def upload(self, source, target):
                self.uploads.append(Path(target).name)
                if Path(target).name == "bundle.tar.gz":
                    self.wire_hash = unified.prep.sha(Path(source))

            def command(self, argv, **kwargs):
                request = json.loads(kwargs["input"])
                assert argv[-1] == "_install"
                assert request["nonce"] == self.nonce and request["archive_sha256"] == self.sha
                assert set(self.uploads) == {"deployment_prepare.py", "unified_publication.py",
                                             "build_unified_native.py", "counterpart_artifacts.py", "bundle.tar.gz"}
                assert request["transfer"]["sha256"] == self.wire_hash
                receipt = unified._receipt(request, unified._root(self.nonce))
                return SimpleNamespace(stdout=json.dumps(receipt))

        return unified.publish(self.inventory, packed["archive"], profile, self.root / profile,
                               expected_sha256=packed["sha256"], connection_factory=FixtureConnection)

    def test_each_profile_packages_only_selected_products_and_plans_without_legacy_checkout(self):
        with patch.object(remote, "pin_for", side_effect=AssertionError("legacy pin selected")):
            for profile in unified.PROVENANCE:
                with self.subTest(profile=profile):
                    publication = self.publish(profile)
                    archive = self.root / f"{profile}.tar"
                    selected = unified.recipe(profile)
                    with tarfile.open(archive) as source:
                        self.assertEqual(set(source.getnames()), {"manifest.json"} |
                                         {"artifacts/" + name for name in selected["binaries"].values()})
                        raw = source.extractfile("manifest.json").read()
                    self.assertNotIn(b"sensitive", raw)
                    self.assertNotIn(b"/private/builder", raw)
                    self.assertEqual(publication["pin"]["receipt_sha256"], unified.prep.sha(self.receipt))
                    hosts = unified.bound_hosts(publication, profile)
                    self.assertEqual(set(hosts[0]["native_binaries"]), set(selected["binaries"]))
                    if profile == "commit-moonshot":
                        self.assertTrue(hosts[0]["native_binaries"]["node"]["path"].endswith("/moonshot-node"))
                        continue
                    trial = remote.plan(publication, {"rate": 1001, "duration": 60, "warmup": 0,
                        "population_profile": "compact-n10-n50-v1", "faulty": [1], "case": "silent-first-leader"})
                    self.assertEqual(trial["protocol"], selected["protocol"])
                    self.assertEqual(sum(trial["settings"]["counts"]), 60060)
                    self.assertEqual(trial["hosts"], hosts)
                    unified.validate_placement(trial)

    def test_gzip_is_deterministic_and_bound_to_original_linux_binaries(self):
        profile = "mysticeti-c"
        archive = self.root / "a.tar.gz"
        # The native WAL contributes a large zero-filled region in each ELF.
        for name in unified.recipe(profile)["binaries"].values():
            binary = self.build / name
            with binary.open("ab") as stream:
                stream.truncate(2**21)
            self.record["artifacts"][name].update(bytes=binary.stat().st_size, sha256=unified.prep.sha(binary))
        self.receipt.write_text(json.dumps(self.record))
        self.package(profile)
        raw = self.root / (profile + ".tar")
        packed = unified.package(self.receipt, profile, archive)
        other = unified.package(self.receipt, profile, self.root / "b.tar.gz")
        self.assertEqual(packed["sha256"], other["sha256"])
        checked = unified.validate(archive, profile)
        self.assertTrue(checked["gzip"])
        self.assertEqual(checked["tar_sha256"], unified.prep.sha(raw))
        self.assertLess(archive.stat().st_size, raw.stat().st_size // 100)
        self.assertEqual(checked["pin"], unified.validate(raw, profile)["pin"])
        with patch.object(unified, "_compress", side_effect=AssertionError("recompressed release")):
            publication = self.publish(profile, packed)
        self.assertEqual(publication["transfer"]["sha256"], packed["sha256"])
        root = self.root / "installation"
        root.mkdir()
        shutil.copyfile(archive, root / "bundle.tar.gz")
        unified._unpack(publication, root)
        for name in unified.recipe(profile)["binaries"].values():
            self.assertEqual(unified.prep.sha(root / "artifacts" / name), self.record["artifacts"][name]["sha256"])
        self.assertFalse((root / "bundle.tar").exists())

    def test_bounded_gzip_rejects_truncation_trailing_data_expansion_and_tampering(self):
        profile = "autobahn"
        packed = unified.package(self.receipt, profile, self.root / "one.tar.gz")
        publication = self.publish(profile, packed)
        root = self.root / "install"
        root.mkdir()
        wire = root / "bundle.tar.gz"
        data = Path(packed["archive"]).read_bytes()
        for invalid in (data[:-1], data + data, data + b"trailer", data[:-8] + bytes(8)):
            wire.write_bytes(invalid)
            with self.assertRaises(ValueError):
                unified.validate(wire, profile)
            with self.assertRaisesRegex(ValueError, "transfer identity"):
                unified._unpack(publication, root)
        wire.write_bytes(data)
        for change in (dict(tar_bytes=1), dict(tar_sha256="0"*64), dict(encoding="raw")):
            altered = dict(publication, transfer=dict(publication["transfer"], **change))
            with self.assertRaisesRegex(ValueError, "size limit|identity"):
                unified._unpack(altered, root)
        self.assertEqual(list(root.iterdir()), [wire])

    def test_rejects_receipt_and_machine_mismatches(self):
        for changed in ({"profile": "debug"}, {"rustc": self.record["rustc"].replace(unified.TARGET, "aarch64-apple-darwin")},
                        {"compiled_features": {}}, {"sources": {}}, {"lock_sha256": "a"*64}):
            self.receipt.write_text(json.dumps(dict(self.record, **changed)))
            with self.assertRaises(ValueError):
                self.package("autobahn-blips")
        path = self.build / "autobahn-blips-native"
        path.write_bytes(b"x" * path.stat().st_size)
        self.record["artifacts"][path.name]["sha256"] = unified.prep.sha(path)
        self.receipt.write_text(json.dumps(self.record))
        with self.assertRaisesRegex(ValueError, "ELF"):
            self.package("autobahn-blips")

    def test_unified_signature_scope_and_fast_path_are_bound_before_ssh(self):
        for profile in ('simpleit-mempool','autobahn','autobahn-blips'):
            publication = self.publish(profile)
            for fast in ([False] if profile=='simpleit-mempool' else [True,False]):
                selected = remote.plan(publication, dict(warmup=0,threshold_signatures=True,use_fast_path=fast))
                unified.validate_placement(selected)
                self.assertTrue(selected['settings']['threshold_signatures'])
                self.assertIs(selected['settings']['use_fast_path'],fast)
                if profile=='simpleit-mempool':
                    self.assertIs(selected['settings']['threshold_lanes_only'],True)
                    self.assertEqual(set(selected['hosts'][0]['native_binaries']),{'cli','node'})

    def test_archive_integrity_and_role_binding(self):
        publication = self.publish("autobahn")
        archive = self.root / "autobahn.tar"
        with self.assertRaises(ValueError):
            unified.validate(archive, "autobahn-blips")
        with patch.object(unified.builder, "inputs", return_value={"wrong": "inputs"}), self.assertRaises(ValueError):
            unified.validate(archive, "autobahn")
        corrupt = deepcopy(publication)
        corrupt["receipts"]["1"]["binaries"][0]["sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "receipts"):
            remote.plan(corrupt, {})
        trial = remote.plan(publication, {})
        trial["hosts"][0]["native_binaries"]["verifier"]["path"] = "/tmp/other"
        with self.assertRaisesRegex(ValueError, "placement differs"):
            remote.execute(trial, self.root / "untrusted-plan",
                           connection_factory=Mock(side_effect=AssertionError("no connection before validation")))
        with self.assertRaisesRegex(ValueError, "archive changed"):
            unified.publish(self.inventory, archive, "autobahn", self.root / "bad", expected_sha256="1"*64,
                            connection_factory=Mock(side_effect=AssertionError("no connection before validation")))
        with tarfile.open(archive) as source:
            offset = source.getmember("artifacts/autobahn-native").offset_data + 64
        data = bytearray(archive.read_bytes())
        data[offset] ^= 1
        archive.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "hash differs"):
            unified.validate(archive, "autobahn")

    def test_unpack_preflight_and_loader_fail_closed(self):
        profile = "simpleit-mempool"
        publication = self.publish(profile)
        nonce = publication["nonce"]
        root = self.root / ("delugi-build-" + nonce)
        root.mkdir(mode=0o700)
        unified._compress(self.root / f"{profile}.tar", root / "bundle.tar.gz")
        with patch.object(unified, "_root", return_value=root), patch.object(unified.prep, "owned_root", return_value=root), \
                patch.object(unified.platform, "system", return_value="Linux"), \
                patch.object(unified.platform, "machine", return_value="x86_64"):
            unified.prep.json_file(root / "owner.json", {"nonce": nonce, "archive_sha256": publication["archive_sha256"],
                                                        "phase": "prepared"})
            with patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")):
                receipt = unified._install(publication)
            with patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="libfoo => not found", stderr="")):
                with self.assertRaisesRegex(ValueError, "dynamic-library"):
                    unified._install(publication)
            host = self.inventory["hosts"][0]
            host["native_binaries"] = {r["name"]: r for r in receipt["binaries"]}
            node = host["native_binaries"]["node"]
            host["binary"] = {k: node[k] for k in ("path", "sha256")}
            request = dict(publication, host=host)
            self.assertEqual(remote.check_artifacts(request)["artifacts"], publication["pin"]["binaries"])
            with self.assertRaisesRegex(ValueError, "publication incomplete"):
                remote.check_artifacts(dict(request, archive_sha256="4"*64))
            with patch.object(shutil, "which", return_value=None), self.assertRaisesRegex(ValueError, "OpenSSL"):
                remote.check_artifacts(request)
            Path(node["path"]).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "binary differs"):
                remote.check_artifacts(request)


if __name__ == "__main__":
    unittest.main()
