"""Independent hashlib/OpenSSL checks for Mysticeti-C's four-key default-observer archive."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
from baselines.mysticeti_wal import Ed25519Verifier, committee_keys
from check_mysticeti_wal_journals import digest, prefix_sha256


def compact(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


def fill(defaults, obj):
    if isinstance(defaults, dict) and isinstance(obj, dict):
        if set(obj) - set(defaults):
            raise ValueError("Config schema differs from the binary's template")
        return {k: fill(v, obj[k]) if k in obj else v for k, v in defaults.items()}
    return obj


def main(archive, cli):
    index = json.loads((archive / "archive.json").read_bytes())
    config = json.loads((archive / "config.json").read_bytes())
    if index["config_sha256"] != digest(archive / "config.json"):
        raise ValueError("Archive index config file hash mismatch")
    # serde serializes the complete typed node/client override structs on signing.
    # Keygen provides their field ordering and default nulls for this ABI.
    with TemporaryDirectory(prefix="mysticeti-schema-") as temp:
        subprocess.run([cli, "--protocol", "mysticeti-c", "--keygen", temp,
                        "--nodes", str(len(config["nodes"]))], check=True, stdout=subprocess.DEVNULL)
        template = json.loads((Path(temp) / "config.json").read_bytes())
        canonical = fill(template, config)
    public_artifacts = [Path(config[k]) for k in ("committee_path", "public_config_path", "client_parameters_path")]
    public_artifacts.extend(map(Path, config["client_parameter_paths"]))
    config_hash = hashlib.sha256(compact([canonical, [digest(p) for p in public_artifacts]])).hexdigest()
    keys = committee_keys(public_artifacts[0])
    verify = Ed25519Verifier()
    summaries = {}
    for i in index["observers"]:
        obs = Path(config["observer_dirs"][i])
        signed = json.loads((obs / "ledger.json").read_bytes())
        body = signed["body"]
        body_hash = hashlib.sha256(compact(body)).digest()
        if i != body["replica"] or body["public_key"] != keys[i].hex():
            raise ValueError("Observer or signer mismatch")
        if config_hash != body["configuration_sha256"] or signed["body_sha256"] != body_hash.hex():
            raise ValueError("Signed config or ledger-body SHA-256 mismatch")
        verify.verify(keys[i], bytes.fromhex(signed["signature_hex"]), body_hash)
        if digest(obs / "output.jsonl") != body["output_jsonl_sha256"]:
            raise ValueError("Observation journal SHA-256 mismatch")
        if prefix_sha256(Path(body["wal_path"]), body["wal_bytes"]) != body["wal_sha256"]:
            raise ValueError("Binary WAL-prefix SHA-256 mismatch")
        summaries[str(i)] = {"openssl_ed25519_verified": True, "body_sha256": body_hash.hex()}
    return {"config_file_sha256": index["config_sha256"], "evidence_configuration_sha256": config_hash,
            "independently_checked": ["committee key identity", "index configuration bytes", "public option files",
                "canonical configuration", "ledger body", "Ed25519 signature", "journal", "WAL prefix"],
            "observers": summaries}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(main(args.archive.resolve(), args.cli.resolve()), indent=2))
