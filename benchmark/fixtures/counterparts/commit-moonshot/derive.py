"""Author-side reference fixtures compiled solely from the frozen, paper-derived schedules."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from nacl.signing import SigningKey


DOMAIN = b"moonshot-independent-fixture-v1\0"
SIGNING_KEYS = [SigningKey(sha256(DOMAIN + b"private-test-key-" + bytes([i])).digest()) for i in range(4)]
OUTPUT = Path(__file__).resolve().parent

def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()

def digest(value):
    return sha256(value).hexdigest()

def block(parent, view, labels):
    transactions = []
    for label in labels:
        raw = ("Moonshot/" + label).encode("ascii")
        transactions.append({"application_id": digest(raw), "bytes_hex": raw.hex()})
    descriptor = {"view": view, "parent": parent, "transactions": transactions}
    descriptor["fixture_id"] = digest(DOMAIN + b"block\0" + encode(descriptor))
    return descriptor

def certificate(name, kind, view, block_id, signers, lock_qc=None):
    def make_vote(i):
        fields = {"block": block_id, "kind": kind, "signer": i, "view": view}
        if lock_qc is not None:
            fields["lock_qc"] = lock_qc
        sig = SIGNING_KEYS[i].sign(DOMAIN + b"statement\0" + encode(fields)).signature
        return {**fields, "fixture_signature": sig.hex()}
    return {"name": name, "kind": kind, "view": view, "block": block_id,
            "votes": [make_vote(i) for i in signers]}

def action(node, kind, view, block_label=None):
    out = {"node": node, "kind": kind, "view": view}
    if block_label:
        out["block_label"] = block_label
    return out

def step(name, release, outputs, *effects):
    return {"name": name, "schedule": release, "output_blocks": list(outputs), "required_effects": list(effects)}

def generate():
    genesis = block(None, 0, [])
    healthy1 = block(genesis["fixture_id"], 1, ["h1/orange", "h1/blue"])
    healthy2 = block(healthy1["fixture_id"], 2, ["h2/green"])
    recover1 = block(genesis["fixture_id"], 1, ["r1/yellow", "r1/red"])
    recover3 = block(recover1["fixture_id"], 3, ["r3/silver", "r3/black"])
    hq1 = certificate("H-Q1", "normal", 1, healthy1["fixture_id"], [0, 1, 2])
    hq2 = certificate("H-Q2", "optimistic", 2, healthy2["fixture_id"], [0, 2, 3])
    hc2 = certificate("H-C2", "commit", 2, healthy2["fixture_id"], [0, 2, 3])
    rq1 = certificate("R-Q1", "normal", 1, recover1["fixture_id"], [0, 2, 3])
    tc2 = certificate("R-T2", "timeout", 2, None, [0, 2, 3], "R-Q1")
    rq3 = certificate("R-Q3", "fallback", 3, recover3["fixture_id"], [0, 2, 3])
    rc3 = certificate("R-C3", "commit", 3, recover3["fixture_id"], [0, 2, 3])
    cases = [
        {
            "case": "healthy", "unavailable": [], "observer": 0, "views": [1, 2],
            "blocks": {"G": genesis, "H1": healthy1, "H2": healthy2},
            "certificates": [hq1, hq2, hc2],
            "steps": [
                step("normal-proposal", "From genesis, leader 0 sends normal H1. Release it to the committee. In particular release it to leader 1 so 1 votes for H1 and sends optimistic H2 before Q1 is observed. Do not let Q1 form at the observer yet.", [], action(1, "send-optimistic-proposal", 2, "H2")),
                step("certify-first", "Release normal votes for H1 to form H-Q1 at nodes including 0,1,2,3. Deliver the QC to all. Hold explicit commit votes from other replicas away from observer 0. Hold the normal H2 proposal sent on entering view 2 so the optimistic H2 can be delivered first.", [], action(0, "send-commit-vote", 1, "H1"), action(1, "send-normal-proposal", 2, "H2")),
                step("prepare-child", "Release optimistic H2 to the view-2 voters. Each voter in H-Q2 must have locked H-Q1 first. Release two distinct H2 optimistic votes to observer 0, including its own if present. Delay other H2 votes and QCs to 0.", [], action(0, "send-optimistic-vote", 2, "H2")),
                step("certify-child", "Release the remaining H-Q2 signature or its complete certificate to 0, and release H-Q2 to peers. No explicit commit quorum or later QC has been delivered to observer 0. The consecutive matching parent-child QCs commit H1, exactly once.", ["H1"], action(0, "send-commit-vote", 2, "H2")),
                step("incomplete-explicit", "Deliver H2 commit votes from signers 0 and 2 to observer 0; replay 2's existing signature. Hold 3's vote, other commit votes and all higher QCs away from 0.", ["H1"]),
                step("explicit-child", "Deliver the third distinct H-C2 matching commit vote (3) to 0. No view-3 QC is present. The explicit commit now releases H2.", ["H1", "H2"]),
                step("replay", "Replay the two prior QCs and H-C2 to the materialized observer. The application prefix remains unchanged.", ["H1", "H2"]),
            ],
        },
        {
            "case": "silent-second-leader", "unavailable": [1], "observer": 0, "views": [1, 2, 3],
            "blocks": {"G": genesis, "R1": recover1, "R3": recover3}, "certificates": [rq1, tc2, rq3, rc3],
            "steps": [
                step("before-silence", "Leader 0 sends normal R1. Active nodes 0,2,3 enter view 2 with R-Q1 and lock R1. Hold all R1 peer commit votes from observer 0; the silent node never votes or proposes. No view-2 block exists.", [], action(0, "send-commit-vote", 1, "R1")),
                step("timeout-amplification", "Expire view 2 separately at 0 and 2. Deliver these two distinct signed T2 messages to node 3 before its own view-2 timer fires. Each lock in these timeouts is R-Q1. This f+1 evidence causes 3 to send its own T2. Hold full TC2 away from 0.", [], action(3, "send-timeout", 2)),
                step("timeout-certificate", "Release the third distinct timeout and TC2 to the three active nodes. All enter view 3; leader 2 sends a fallback proposal extending R1 justified by R-Q1 and R-T2. The timeout certificate itself commits nothing.", [], action(2, "send-fallback-proposal", 3, "R3")),
                step("certify-across-gap", "Release fallback R3 and R-Q3 to all active nodes. The previous block is the parent in height but its QC is from view 1. Q1 and Q3 do not satisfy consecutive-view chaining. Hold third-party commit votes from observer 0.", [], action(0, "send-fallback-vote", 3, "R3"), action(0, "send-commit-vote", 3, "R3")),
                step("incomplete-explicit", "Release matching R3 commit votes from 0 and 2 to observer 0; replay 2's vote. Keep all R1 commit quorums, a third distinct R3 commit vote, and higher QCs away.", []),
                step("explicit-plus-ancestry", "Release R3 commit vote from 3 to complete R-C3. The explicit rule commits R3 and its outstanding ancestor R1; the first actual output must contain R1 transactions before R3 transactions.", ["R1", "R3"]),
                step("replay", "Replay R-T2, R-Q3, and R-C3 to observer 0. No transaction is repeated.", ["R1", "R3"]),
            ],
        },
    ]
    for case in cases:
        for event in case["steps"]:
            event["output_tx_ids"] = [
                tx["application_id"] for name in event["output_blocks"] for tx in case["blocks"][name]["transactions"]
            ]
    return {
        "schema": "commit-moonshot/oracle-v1",
        "protocol": "paper-derived Commit Moonshot (DSN 2024, Figures 3 and 4)",
        "n": 4, "f": 1, "quorum": 3, "leader_of_view": "(view - 1) % 4",
        "fixture_public_keys_ed25519": [k.verify_key.encode().hex() for k in SIGNING_KEYS],
        "cases": cases,
    }

if __name__ == "__main__":
    body = json.dumps(generate(), ensure_ascii=True, indent=2) + "\n"
    target = OUTPUT / "vectors.json"
    if sys.argv[1:] == ["--write"]:
        with target.open("x") as f:
            f.write(body)
    elif sys.argv[1:] or body.encode() != target.read_bytes():
        sys.exit("regenerated bytes differ, or unsupported arguments")
    print("vectors.json", digest(body.encode()))
