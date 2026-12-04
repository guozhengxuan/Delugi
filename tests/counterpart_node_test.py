import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import counterpart_artifacts
import counterpart_node


class CounterpartNodeTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        for module in (counterpart_artifacts, counterpart_node):
            shutil.copyfile(module.__file__, self.scripts / Path(module.__file__).name)
        verifier_root = patch.object(counterpart_artifacts, "ROOT", self.root)
        verifier_root.start()
        self.addCleanup(verifier_root.stop)
        self.manifest = self.root / "installed.json"

    def bundle(self, profile):
        directory = self.root / (profile + " fixture")
        directory.mkdir()
        # The executable exports its PID and original argument vector. No socket
        # is bound, so this checks exec semantics without a protocol dependency.
        cli = directory / "common-node"
        cli.write_text("#!" + sys.executable + "\n"
                       "import json,os,sys\n"
                       "print(json.dumps({'pid':os.getpid(),'argv':sys.argv[1:],'cwd':os.getcwd()}))\n"
                       "sys.exit(17)\n")
        cli.chmod(0o700)
        node = directory / (profile + "-native")
        node.write_bytes(b"native fixture")
        node.chmod(0o700)
        source = directory / "fixture.rs"
        source.write_text("// source fixture\n")
        doc = {
            "format": counterpart_artifacts.FORMAT,
            "profile": profile,
            "status": "built",
            "commands": [{"argv": ["cargo", "build"]}],
            "sources": {
                source.relative_to(self.root).as_posix(): {
                    "path": str(source),
                    "sha256": counterpart_artifacts.digest(source),
                }
            },
            "artifacts": {
                role: {"file": path.name, "sha256": counterpart_artifacts.digest(path), "bytes": path.stat().st_size}
                for role, path in (("node", node), ("cli", cli))
            },
        }
        receipt = directory / "build-receipt.json"
        receipt.write_text(json.dumps(doc))
        return receipt

    def process(self, args):
        return subprocess.Popen([sys.executable,"-B",str(self.scripts / "counterpart_node.py"),*args],
                                cwd=self.root, env=dict(os.environ,DELUGI_COUNTERPART_MANIFEST=str(self.manifest)),
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)

    def test_exec_preserves_pid_status_cwd_and_arguments(self):
        profile = "simpleit-mempool"
        counterpart_node.create_manifest(self.manifest,[self.bundle(profile)])
        args = ["--config","path with spaces;literal", "--protocol",profile,"--id","3","--keygen","--manifest"]
        proc = self.process(args)
        stdout,stderr = proc.communicate(timeout=10)
        self.assertEqual(stderr,"")
        self.assertEqual(proc.returncode,17)
        self.assertEqual(json.loads(stdout),{"pid":proc.pid,"argv":args,"cwd":str(self.root.resolve())})

    def test_known_unbuilt_unknown_and_duplicate_selection_fail(self):
        counterpart_node.create_manifest(self.manifest,[self.bundle("autobahn")])
        for args,error in [(["--protocol","mysticeti-c"],"no installed bundle"),
                           (["--protocol","commit-moonshot"],"no installed bundle"),
                           (["--protocol","other"],"unsupported counterpart"),
                           (["--protocol","autobahn","--protocol","autobahn-blips"],"exactly one")]:
            with self.subTest(args=args):
                proc=self.process(args)
                stdout,stderr=proc.communicate(timeout=10)
                self.assertEqual(stdout,"")
                self.assertNotEqual(proc.returncode,0)
                self.assertIn(error,stderr)

    def test_profile_hash_source_and_artifacts_are_bound(self):
        receipt=self.bundle("autobahn")
        counterpart_node.create_manifest(self.manifest,[receipt])
        self.assertEqual(counterpart_node.resolve_receipt(self.manifest, "autobahn"), receipt)
        original = self.manifest.read_bytes()
        doc = json.loads(original)
        doc["profiles"]["autobahn-blips"]=doc["profiles"].pop("autobahn")
        self.manifest.write_text(json.dumps(doc))
        with self.assertRaisesRegex(ValueError,"receipt/profile mismatch"):
            counterpart_node.resolve_receipt(self.manifest, "autobahn-blips")
        self.manifest.write_bytes(original)
        before=receipt.read_bytes()
        receipt.write_bytes(before+b" ")
        with self.assertRaisesRegex(ValueError,"receipt SHA-256 mismatch"):
            counterpart_node.resolve_receipt(self.manifest, "autobahn")
        receipt.write_bytes(before)
        source = receipt.parent / "fixture.rs"
        content = source.read_bytes()
        source.write_bytes(content+b"x")
        with self.assertRaisesRegex(ValueError,"build source changed"):
            counterpart_node.resolve(self.manifest,"autobahn")
        source.write_bytes(content)
        (receipt.parent/"common-node").write_bytes(b"unverified")
        with self.assertRaisesRegex(ValueError,"artifact mismatch"):
            counterpart_node.resolve(self.manifest,"autobahn")

    def test_manifest_creation_rejects_duplicates_and_existing_destination(self):
        r=self.bundle("simpleit-dispersed")
        with self.assertRaisesRegex(ValueError,"multiple receipts"):
            counterpart_node.create_manifest(self.manifest,[r,r])
        self.assertFalse(self.manifest.exists())
        counterpart_node.create_manifest(self.manifest,[r])
        old=self.manifest.read_bytes()
        with self.assertRaises(FileExistsError):
            counterpart_node.create_manifest(self.manifest,[r])
        self.assertEqual(self.manifest.read_bytes(),old)

    def test_argument_order_and_literal_option_values(self):
        args=["--config","--protocol","--manifest","x.json","--id","0","--protocol","autobahn","--help"]
        m,p,child=counterpart_node.forwarded(args)
        self.assertEqual((m,p),("x.json","autobahn"))
        self.assertEqual(child,["--config","--protocol","--id","0","--protocol","autobahn","--help"])
        with self.assertRaisesRegex(ValueError,"multiple --manifest"):
            counterpart_node.forwarded(["--manifest","a","--manifest","b"])


if __name__=="__main__":
    unittest.main()
