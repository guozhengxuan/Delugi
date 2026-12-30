#!/usr/bin/env python3
"""Run the pinned Opt-Mempool-Simple-IT cut handlers under virtual time.

Usage: python3 scripts/robustness/simple_replay.py --out /path/to/results
An isolated crate imports the checkout's ordering methods, types, leader rule,
aggregators and verification. Only IO, scheduling and ready inputs are fixtures.
No changes are made to the pinned checkout or its lockfile. Cargo runs offline.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PIN = HERE.parents[1] / "core/simple-it"
SOURCE = PIN / "mempool"
MANIFEST = PIN / "mempool-sources.json"
DRIVER = HERE / "simple_replay.rs"
FILES = (
    "Cargo.lock", "config/Cargo.toml", "config/src/lib.rs",
    "crypto/Cargo.toml", "crypto/src/lib.rs",
    *(f"primary/src/{name}.rs" for name in
      ("primary", "core", "leader", "aggregators", "messages", "error")),
)


def checked_inputs():
    pin = json.loads(MANIFEST.read_text())
    if pin["reference"] != "Opt-Mempool-Simple-IT-Failure":
        raise ValueError("unexpected Simple-IT variant")
    for name in FILES:
        if sha(SOURCE / name) != pin["tree_files_sha256"][name]:
            raise ValueError(f"source pin changed: {name}")
    return pin


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def separate(text, begin, end):
    if text.count(begin) != 1:
        raise ValueError(f"expected one method boundary {begin!r}")
    first = text.index(begin)
    return text[first:text.index(end, first)]


def project(path):
    """Import native handlers verbatim. Do not pull in RocksDB or open sockets."""
    (path / "src").mkdir()
    for name in ("config", "crypto"):
        (path / name / "src").mkdir(parents=True)
        for file in ("Cargo.toml", "src/lib.rs"):
            shutil.copyfile(SOURCE / name / file, path / name / file)
    shutil.copyfile(SOURCE / "Cargo.lock", path / "Cargo.lock")
    for name in ("messages", "aggregators", "error", "leader"):
        filename = f"{name}.rs"
        shutil.copyfile(SOURCE / "primary/src" / filename, path / "src" / filename)
    primary = (SOURCE / "primary/src/primary.rs").read_text()
    (path / "src/primary.rs").write_text(
        "use crate::messages::*; use crypto::{PublicKey, Digest}; "
        "use serde::{Serialize, Deserialize};\n"
        + separate(primary, "pub type Height =", "#[derive(Serialize)]\npub enum PrimaryMessageRef")
    )
    core = (SOURCE / "primary/src/core.rs").read_text()
    methods = [
        separate(core, "    async fn process_cut_vote(", "    #[async_recursion]\n    async fn process_certificate("),
        separate(core, "    fn current_cut(", "    fn sanitize_header("),
        separate(core, "    async fn handle_timeout(", "    async fn handle_tc("),
        separate(core, "    fn sanitize_timeout_accept(", "    async fn process_forwarded_message("),
    ]
    (path / "src/native.rs").write_text("impl Core {\n" + "\n".join(methods) + "}\n")
    shutil.copyfile(DRIVER, path / "src/main.rs")
    (path / "Cargo.toml").write_text("""[package]
name = "simple-silent-replay"
version = "0.1.0"
edition = "2018"
publish = false

[workspace]

[dependencies]
config = { path = "config" }
crypto = { path = "crypto" }
tokio = { version = "1", features = ["sync", "rt", "time"] }
ed25519-dalek = "1.0.1"
futures = "0.3"
bincode = "1.3"
bytes = "1"
serde = { version = "1", features = ["derive"] }
log = "0.4"
async-recursion = "0.3.2"
thiserror = "1"

[profile.dev]
opt-level = 1
debug = 0
incremental = false
""")


def run(out):
    pin = checked_inputs()
    out.mkdir(parents=True, exist_ok=True)
    for name in ("summary.csv", "events.csv", "manifest.json"):
        if (out / name).exists():
            raise FileExistsError(f"select a fresh output directory: {out}")
    with tempfile.TemporaryDirectory(prefix="simple-replay-") as tmp:
        work = Path(tmp)
        project(work)
        subprocess.run(["cargo", "run", "--quiet", "--offline", "--", str(out)],
                       cwd=work, check=True)
        source_hashes = {name: pin["tree_files_sha256"][name] for name in FILES}
        metadata = dict(
            upstream=pin["upstream_git_commit"], variant=pin["reference"],
            source_hashes=source_hashes,
            projected_handlers_sha256=sha(work / "src/native.rs"),
            driver_sha256=sha(DRIVER), generator_sha256=sha(Path(__file__)),
            resolved_lock_sha256=sha(work / "Cargo.lock"),
            timing="virtual milliseconds, immediate self, ready certified tips, zero local work",
            ordering="native signature-free cut handlers and aggregators, simulated authenticated channels",
            timeout_multiplier=8, failed_round=6, hop_ms=10, sizes=[7, 31],
            bounds_ms=[20, 50, 100, 150, 200],
            outputs={name: sha(out / name) for name in ("summary.csv", "events.csv")},
        )
        (out / "manifest.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    run(parser.parse_args().out.resolve())
