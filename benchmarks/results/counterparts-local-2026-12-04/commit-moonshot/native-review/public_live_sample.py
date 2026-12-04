"""Export and verify a small public record of a native explicit commit without a replica's private key."""
import argparse
import hashlib
import json
from pathlib import Path

from moonshot_native_independent import Reader, decode_block, decode_commit_proof, digest, public_json


def load(path):
    return json.loads(path.read_bytes())


def extract(config_path):
    root = config_path.resolve().parent
    config = load(config_path)
    observer = config["active"][0]
    directory = root / Path(config["nodes"][observer]["observer_dir"]).name
    final = load(directory / "final.json")
    evidence = load(directory / "evidence.json")
    rows = [json.loads(line) for line in (directory / "output.jsonl").read_text().splitlines()]
    for name, field in (("output.jsonl", "output_sha256"), ("evidence.json", "evidence_sha256")):
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != final["body"][field]:
            raise ValueError(f"signed archive digest doesn't match {name}")
    for item, row in zip(evidence["committed_blocks"], rows, strict=True):
        block = item["block"]
        if item["proof"]["proof_kind"] != "explicit" or not block["transactions"]:
            continue
        prepares = [qc for qc in evidence["retained_prepare_qcs"] if qc["block_id"] == block["id"]]
        if prepares:
            break
    else:
        raise ValueError("no nonempty explicit commit with same-subject retained prepare evidence")
    tcs = sorted(evidence["retained_timeout_certificates"], key=lambda tc: tc["view"])
    return {
        "public_keys": [node["public_key"] for node in config["nodes"]],
        "active": config["active"],
        "observer_final": final,
        "committed_record": item,
        "reported_output": row,
        "retained_prepare_qc": prepares[0],
        "first_retained_tc": tcs[0] if tcs else None,
    }


def verify(sample):
    reader = Reader(sample["public_keys"], sample["active"])
    final = sample["observer_final"]
    fb = final["body"]
    preimage = json.dumps(fb, separators=(",", ":"), ensure_ascii=False).encode()
    body_hash = hashlib.sha256(preimage).digest()
    if body_hash.hex() != final["body_sha256"] or fb["public_key"] != sample["public_keys"][fb["observer"]]:
        raise ValueError("final body identity")
    reader.signed(fb["observer"], final["signature_hex"], body_hash)
    item = sample["committed_record"]
    row = sample["reported_output"]
    block = item["block"]
    if "raw_block_bincode_hex" in item:
        if public_json(decode_block(bytes.fromhex(item["raw_block_bincode_hex"]))) != block:
            raise ValueError("raw block differs from the public JSON record")
        if decode_commit_proof(bytes.fromhex(item["raw_proof_bincode_hex"])) != item["proof"]:
            raise ValueError("raw quorum proof differs from the public JSON record")
    bid, requests = reader.block(block)
    if not requests or block["proposer"] not in sample["active"]:
        raise ValueError("expected a nonempty block from an eligible proposer")
    if bid != digest(item["block_id"]) or bid != digest(row["block_id"]) or row["request_ids"] != requests:
        raise ValueError("payload/record identity")
    if row["run_id"] != fb["run_id"] or row["ordinal"] != item["ordinal"] or row["view"] != block["view"]:
        raise ValueError("run or observed output identity")
    prepare = sample["retained_prepare_qc"]
    commit = item["proof"]["commit_qc"]
    if item["proof"]["proof_kind"] != "explicit":
        raise ValueError("expected explicit commit proof")
    for qc in (prepare, commit):
        if digest(qc["block_id"]) != bid or qc["view"] != block["view"]:
            raise ValueError("certificate subject")
    signers = {
        "prepare": reader.qc(prepare, "prepare"),
        "commit": reader.qc(commit, "commit"),
    }
    if sample["first_retained_tc"] is not None:
        signers["timeout"] = reader.tc(sample["first_retained_tc"])
    return {"view": block["view"], "request_ids": requests, "voters": signers}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--config", type=Path, help="Extract from a complete public process archive")
    src.add_argument("--sample", type=Path, help="Authenticate a previously extracted sample")
    parser.add_argument("--output", type=Path, help="Save the extracted public statements")
    args = parser.parse_args()
    sample = extract(args.config) if args.config else load(args.sample)
    summary = verify(sample)
    if args.output:
        args.output.write_text(json.dumps(sample, separators=(",", ":")) + "\n")
    print(json.dumps(summary))
