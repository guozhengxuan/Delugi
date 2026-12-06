"""Independently verify fixture signatures, body identities, commit prefixes and port reports."""
import argparse
import copy
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
FIXTURE_SHA256 = "449f1aa933948ba455365556f7d037cad7a83f0e1d0dc584dd28c031672f634d"
DOMAIN = b"moonshot-independent-fixture-v1\x00"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()

def read_document():
    raw = (HERE / "vectors.json").read_bytes()
    require(sha(raw) == FIXTURE_SHA256, "changed frozen vectors")
    return json.loads(raw)

def check_certificate(cert, keys):
    votes = cert["votes"]
    require(len(votes) == 3, "not exactly one minimal fixture quorum")
    seen = set()
    for vote in votes:
        signer = vote["signer"]
        require(type(signer) is int and 0 <= signer < 4 and signer not in seen, "duplicate or out-of-committee signer")
        seen.add(signer)
        require(all(vote[k] == cert[k] for k in ("kind", "view", "block")), "inconsistent signed vote statement")
        fields = {k:v for k,v in vote.items() if k != "fixture_signature"}
        keys[signer].verify(bytes.fromhex(vote["fixture_signature"]), DOMAIN + b"statement\x00" + canonical(fields))
    return seen

def check_file(doc):
    keys = [Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)) for key in doc["fixture_public_keys_ed25519"]]
    for case in doc["cases"]:
        blocks, by_name = case["blocks"], {}
        for label, block in blocks.items():
            for tx in block["transactions"]:
                require(sha(bytes.fromhex(tx["bytes_hex"])) == tx["application_id"], "application bytes do not match ID")
            fields = {k:v for k,v in block.items() if k != "fixture_id"}
            require(sha(DOMAIN + b"block\x00" + canonical(fields)) == block["fixture_id"], "block body mismatch " + label)
        for cert in case["certificates"]:
            require(not (check_certificate(cert, keys) & set(case["unavailable"])), "certificate depended on a silent node")
            by_name[cert["name"]] = cert
        for s in case["steps"]:
            derived = [t["application_id"] for b in s["output_blocks"] for t in blocks[b]["transactions"]]
            require(derived == s["output_tx_ids"], "wrong derived application prefix")
        if case["case"] == "healthy":
            parent, child, explicit = [by_name[x] for x in ("H-Q1","H-Q2","H-C2")]
            require(parent["view"]+1 == child["view"] and blocks["H2"]["parent"] == parent["block"], "two-chain fixture invalid")
            require(child["block"] == explicit["block"] and child["view"] == explicit["view"], "wrong explicit commit")
        else:
            parent, timeout, child, explicit = [by_name[x] for x in ("R-Q1","R-T2","R-Q3","R-C3")]
            require(all(v["lock_qc"] == parent["name"] for v in timeout["votes"]), "TC highest lock mismatch")
            require(parent["view"]+1 == timeout["view"] == child["view"]-1 and blocks["R3"]["parent"]==parent["block"], "no TC view gap")
            require(child["kind"] == "fallback" and (child["block"], child["view"]) == (explicit["block"], explicit["view"]), "wrong fallback or explicit commit")
        votes = case["certificates"][0]["votes"]
        wrong_sets = []
        repeated, mixed, changed = (copy.deepcopy(case["certificates"][0]) for _ in range(3))
        repeated["votes"][1] = votes[0]
        mixed["votes"][0]["kind"] = "optimistic"
        changed["votes"][0]["fixture_signature"] = bytes(64).hex()
        for cert in (repeated, mixed, changed):
            try:
                check_certificate(cert, keys)
            except (ValueError, InvalidSignature):
                continue
            raise AssertionError("invalid evidence accepted")

def compare(doc, report):
    require(report.get("schema") == "commit-moonshot/candidate-results-v1", "wrong candidate export schema")
    cases = report.get("cases", [])
    require(len(cases) == len(doc["cases"]), "missing or duplicate cases")
    names = {c["case"]:c for c in cases}
    for case in doc["cases"]:
        result = names[case["case"]]
        require(result["observer"] == case["observer"], "wrong observation process")
        require(len(result["steps"]) == len(case["steps"]), "missing checkpoints")
        for actual, expected in zip(result["steps"], case["steps"]):
            require(actual["name"] == expected["name"], "reordered checkpoints")
            require(actual["output_tx_ids"] == expected["output_tx_ids"], "wrong tx prefix: "+actual["name"])
            for effect in expected["required_effects"]:
                require(effect in actual["effects"], "missing protocol event: "+str(effect))
        receipts = result["certificates"]
        require(len(receipts) == len(case["certificates"]), "missing captured proof")
        for observed, reference in zip(receipts, case["certificates"]):
            expected_signers = sorted(v["signer"] for v in reference["votes"])
            require(sorted(observed["signers"]) == expected_signers, "unexpected scheduled proof signers")
            for field in ("name","kind","view"):
                require(observed[field] == reference[field], "wrong certificate metadata")
            label = next((k for k,v in case["blocks"].items() if v["fixture_id"] == reference["block"]), None)
            require(observed["block_label"] == label, "wrong certificate payload")
            require(isinstance(observed["raw_evidence_sha256"], str) and len(bytes.fromhex(observed["raw_evidence_sha256"])) == 32, "missing raw proof digest")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate_report", nargs="?", type=Path)
    args = p.parse_args()
    doc = read_document()
    check_file(doc)
    if args.candidate_report:
        compare(doc,json.loads(args.candidate_report.read_bytes()))
        print("Matched scheduled prefixes, required emitted effects, and scheduled certificate identities. Verify the cited raw native evidence separately.")
    print("2 cases; 14 checkpoints; 21 positive fixture signatures checked; 6 rejection probes.")
if __name__=="__main__":
    main()
