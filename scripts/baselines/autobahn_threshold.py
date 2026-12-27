"""Autobahn's compact threshold signatures, setup and evidence."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PREFIX = "DELUGI_AUTOBAHN_THRESHOLD_"
PUBLIC = "threshold-public.json"
METRICS = "threshold-metrics.json"
COMPACT_MODE = "threshold-bls-v2"
LEGACY_DUAL_MODE = "ed25519+threshold-bls-v1"
PHASES = ("availability", "prepare", "fast", "confirm")
OPS = ("sign", "verify_share", "combine", "verify_certificate")


def check_validator_logs(paths):
    """A Tokio listener task can fail while its enclosing process stays alive."""
    for path in paths:
        with path.open("rb") as stream:
            if any(b"panicked at " in line or b"Failed to bind TCP port" in line for line in stream):
                raise RuntimeError(f"Autobahn native task failed in {path.name}")


def mode(enabled):
    if type(enabled) is not bool:
        raise ValueError("Autobahn threshold_signatures must be a boolean")
    return COMPACT_MODE if enabled else "ed25519"


def clean_environment(env=None):
    return {k: v for k, v in (os.environ if env is None else env).items()
            if not k.startswith(PREFIX) and k != "DELUGI_AUTOBAHN_PRECONNECT"}


def authority(name):
    raw = base64.b64decode(name, validate=True)
    if len(raw) != 32:
        raise ValueError("invalid Autobahn authority")
    return raw.hex()


def share(directory, name):
    return directory / f"threshold-{authority(name)}.json"


def _read(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 1024 * 1024:
        raise ValueError(f"invalid or missing Autobahn {path.name}")
    return path.read_bytes()


def public_hash(directory):
    return hashlib.sha256(_read(directory / PUBLIC)).hexdigest()


def generate(binary, committee, private, run=None, *, schema="autobahn-threshold-keys-v2"):
    """Run the native dealer once and retain only the public file by the committee."""
    private.mkdir(mode=0o700)
    members = json.loads(committee.read_bytes())["authorities"]
    shares = [share(private, name) for name in members]
    (run or subprocess.run)([str(binary), "threshold-keys", str(committee), str(private)],
                            env=clean_environment(), check=True, capture_output=True, timeout=120)
    public = private / PUBLIC
    if set(private.iterdir()) != {public, *shares}:
        raise ValueError("native Autobahn dealer output differs from committee")
    data = _read(public)
    keys = json.loads(data)
    if (set(keys) != {"schema", "members", "availability", "quorum", "fast"}
            or keys.get("schema") != schema
            or keys.get("members") != sorted(authority(name) for name in members)):
        raise ValueError("native Autobahn threshold committee differs")
    for path in shares:
        if path.is_symlink() or not path.is_file() or not path.stat().st_size or path.stat().st_nlink != 1:
            raise ValueError("invalid native Autobahn threshold share")
        path.chmod(0o600)
    destination = committee.parent / PUBLIC
    with destination.open("xb") as stream:
        stream.write(data)
    return public_hash(committee.parent)


def primary_environment(public_dir, private_dir, name, observer):
    observer.mkdir(mode=0o700, exist_ok=True)
    secret = share(private_dir, name)
    if secret.is_symlink() or not secret.is_file() or secret.stat().st_mode & 0o077:
        raise ValueError("missing or exposed private threshold share")
    return {PREFIX+"PUBLIC": str(public_dir / PUBLIC), PREFIX+"PRIVATE": str(secret),
            PREFIX+"METRICS": str(observer / METRICS)}


def verifier_environment(directory, enabled):
    env = clean_environment()
    env["DELUGI_AUTOBAHN_PYTHON"] = sys.executable
    if enabled:
        env[PREFIX+"PUBLIC"] = str(directory / PUBLIC)
    return env


def check_proof(proof, key_hash):
    enabled = key_hash is not None
    # Old Ed25519-only archives predate these two metadata fields.
    if (proof.get("signature_mode", "ed25519") != mode(enabled)
            or proof.get("native_qc_binds_lane_tip_map", False) is not enabled
            or (enabled and proof.get("qc_signer_identities_available") is not False)
            or proof.get("threshold_public_sha256") != key_hash):
        raise ValueError("Autobahn typed proof signature mode or public keys differ")


def check_slot_cuts(verified, replicas):
    """Compare every overlapping native prefix, including unmaterialized slots."""
    if not verified or [row.get("id") for row in verified] != list(replicas):
        raise ValueError("wrong Autobahn cut projection replicas")
    for row in verified:
        cuts = row.get("slot_cuts")
        if (not isinstance(cuts, list) or not cuts or len(cuts) != row.get("complete_slots")
                or any(not isinstance(cut, str) or not re.fullmatch(r"[0-9a-f]{64}", cut) for cut in cuts)):
            raise ValueError(f"invalid native cut projection for replica {row['id']}")
    longest = max(verified, key=lambda row: len(row["slot_cuts"]))
    for row in verified:
        for slot, (actual, expected) in enumerate(zip(row["slot_cuts"], longest["slot_cuts"]), 1):
            if actual != expected:
                raise ValueError(f"conflicting native cuts at slot {slot} on replicas "
                                 f"{longest['id']} and {row['id']}")
    return {"verified": True, "common_slots": min(len(row["slot_cuts"]) for row in verified),
            "longest_prefix": len(longest["slot_cuts"])}


def check_fast_path(verified, use_fast_path, phases=None):
    """Check the requested policy against typed commits and optional cluster-wide BLS counters."""
    if type(use_fast_path) is not bool or not verified:
        raise ValueError("missing Autobahn fast-path policy or verified slots")
    for row in verified:
        total, fast, slow = (row.get(key) for key in ("complete_slots", "fast_slots", "slow_slots"))
        if (any(type(n) is not int or n < 0 for n in (total, fast, slow))
                or not total or fast + slow != total):
            raise ValueError("inconsistent Autobahn fast/slow slot counts")
        if fast and not use_fast_path:
            raise ValueError("Autobahn fast commit despite disabled fast path")
    if phases is None:
        return
    # An enabled fast path may legitimately time out on every slot. Disabling
    # it must suppress the extra n-of-n share even if no fast QC ever formed.
    if not use_fast_path and any(phases["fast"].values()):
        raise ValueError("Autobahn fast threshold operations despite disabled fast path")
    if use_fast_path:
        for op in ("sign", "verify_share"):
            if not phases["fast"][op]:
                raise ValueError(f"Autobahn fast path enabled without threshold fast {op} operations")
    for phase, slots in (("fast", "fast_slots"), ("prepare", "slow_slots"), ("confirm", "slow_slots")):
        if any(row[slots] for row in verified):
            for op in OPS:
                if not phases[phase][op]:
                    raise ValueError(f"Autobahn commits lack successful threshold {phase} {op} operations")


def metrics(observer, name, key_hash):
    row = json.loads(_read(observer / METRICS))
    if (set(row) != {"schema", "public_sha256", "signer", "phases"}
            or row["schema"] != "autobahn-threshold-v1" or row["public_sha256"] != key_hash
            or row["signer"] != authority(name) or set(row["phases"]) != set(PHASES)):
        raise ValueError("Autobahn threshold counters do not match the validator or public keys")
    for counts in row["phases"].values():
        if set(counts) != set(OPS) or any(type(v) is not int or not 0 <= v < 2**64 for v in counts.values()):
            raise ValueError("invalid Autobahn threshold operation counts")
    return row


def require_consensus_operations(phases):
    for op in OPS:
        if not any(phases[phase][op] for phase in ("prepare", "fast", "confirm")):
            raise ValueError(f"Autobahn commits lack successful threshold consensus {op} operations")


def summarize(by_replica, verified, key_hash):
    if (not by_replica or len({row["signer"] for row in by_replica.values()}) != len(by_replica)
            or any(row["public_sha256"] != key_hash for row in by_replica.values())
            or not {row["id"] for row in verified} <= set(by_replica)):
        raise ValueError("Autobahn threshold counters span different committees or omit a validator")
    phases = {phase: {op: sum(row["phases"][phase][op] for row in by_replica.values())
                      for op in OPS} for phase in PHASES}
    totals = {op: sum(phase[op] for phase in phases.values()) for op in OPS}
    if any(row["complete_slots"] > 0 for row in verified):
        require_consensus_operations(phases)
    if any(row.get("transactions", 0) > 0 for row in verified):
        for op in OPS:
            if not phases["availability"][op]:
                raise ValueError(f"Autobahn outputs lack successful threshold availability {op} operations")
    return {"public_sha256": key_hash, "by_replica": by_replica, "phases": phases, "totals": totals,
            "scope": "Cumulative lower bounds for successful operations on running native primaries. Snapshots are published at powers of two. Offline verification excluded."}
