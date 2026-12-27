"""Verify an Autobahn full/compact ledger against the native binary's typed slot projection."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys


def demand(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_bytes())


def replay(verifier, root, replica, ledger, *, compact_qc=False, slot_values=None):
    command = [verifier, root / "committee.json", root / f"observer-{replica}/proofs"]
    if slot_values is not None:
        command.append("--project-cuts")
    run = subprocess.run(command, stdout=subprocess.PIPE, check=True, text=True)
    canonical = []
    decisions = []
    cut = None
    for line in run.stdout.splitlines():
        if line.startswith("H "):
            _, slot, height, author, header, parent, batches = line.split(" ", 6)
            canonical.append((int(slot), int(height), author, header, parent, [v for v in batches.split(",") if v]))
        elif line.startswith("C "):
            _, slot, fingerprint = line.split(" ")
            demand(cut is None and int(slot) == len(decisions)+1 and
                   re.fullmatch(r"[0-9a-f]{64}", fingerprint), "invalid native cut projection")
            cut = fingerprint
        else:
            label, slot, view, phase, signers = line.split(" ")
            demand(label == "S", "unknown native proof projection")
            demand((signers == "threshold") == compact_qc, "native QC signer projection differs from signature mode")
            if slot_values is not None:
                demand(int(slot) == len(decisions)+1 and cut is not None, "missing native cut projection")
                # Compare every pair of overlapping prefixes, even when a
                # third replica stopped earlier or the cut carried no data.
                first, prior = slot_values.setdefault(int(slot), (replica, cut))
                demand(prior == cut,
                       f"conflicting native cuts at slot {slot} on replicas {first} and {replica}")
            cut = None
            decisions.append({"slot":int(slot),"view":int(view),"phase":phase,
                              "signers":None if compact_qc else signers.split(",")})
    demand(cut is None, "native cut without a slot proof")
    demand(decisions, "missing typed slot proofs")
    observed = [(h["slot"], h["height"], h["author"], h["header_id"], h["parent_id"], h["batches"])
                for h in ledger["native_ordered_headers"]]
    demand(all(request["origin"] == replica for request in ledger["requests"]), "ledger request origin mismatch")
    demand(canonical[:len(observed)] == observed, "observer headers differ from verified native slot projection")
    count = ledger["contiguous_headers_materialized"]
    demand(type(count) is int and 0 <= count <= len(observed), "invalid materialized header count")
    demand(ledger["payload_blocked_headers"] == len(observed)-count, "inconsistent pending header count")
    receipt = ledger["compact_receipt"]
    payload_size = receipt["useful_bytes"]
    digest = hashlib.sha256()
    ordinal = 0
    batches = []
    prefix = []
    seen = set()
    outputs = ledger["outputs"] if ledger["cohort_observer"] == "full" else None
    replay_count = count
    if "partial_header_batches" in ledger:
        partial = ledger["partial_header_batches"]
        demand(isinstance(partial, list) and partial and count < len(observed),
               "invalid partial header batches")
        replay_count += 1
    for index, (_, _, _, _, _, payload) in enumerate(observed[:replay_count]):
        if index == count:
            # A cutoff may split the next verified header only at a batch
            # boundary. Already emitted digests do not consume output positions.
            fresh = list(dict.fromkeys(batch for batch in payload if batch not in seen))
            demand(len(partial) < len(fresh) and partial == fresh[:len(partial)],
                   "partial header batches differ from native prefix")
            payload = partial
        for batch in payload:
            if batch in seen:
                continue
            seen.add(batch)
            raw = (root / f"observer-{replica}/worker-0" / f"batch-{batch}.bin").read_bytes()
            demand(hashlib.sha512(raw).digest()[:32].hex() == batch, "worker payload digest mismatch")
            variant, transactions = struct.unpack_from("<IQ", raw)
            demand(variant == 0 and transactions <= (len(raw)-12)//8, "invalid native bincode batch")
            offset = 12
            for _ in range(transactions):
                size, = struct.unpack_from("<Q", raw, offset)
                offset += 8
                tx = raw[offset:offset+size]
                offset += size
                demand(len(tx) == size and size >= 40 and tx[:16] == bytes([1])+bytes(7)+b"DLGCOH01", "bad application payload")
                origin, sequence, useful = struct.unpack_from("<QQQ",tx,16)
                demand(useful == payload_size and size == useful+40 and
                       tx[40:] == bytes((origin+sequence+i)%251 for i in range(useful)), "application identity/body mismatch")
                identity = f"{origin}:{sequence}:{hashlib.blake2b(tx[8:]).digest()[:32].hex()}"
                if outputs is not None:
                    row = outputs[ordinal]
                    demand((row["output_index"],row["origin"],row["sequence"],row["useful_bytes"],row["request_id"],row["exact_batch_id"])
                           == (ordinal,origin,sequence,useful,identity,batch), "exact output ordinal or content mismatch")
                encoded = json.dumps([ordinal,identity,batch],separators=(",",":")).encode()
                digest.update(struct.pack("<Q",len(encoded))); digest.update(encoded)
                ordinal += 1
            demand(offset == len(raw), "trailing or truncated native batch")
            row = {"exact_batch_id":batch,"payload_bytes":len(raw)-12-8*transactions,
                   "output_count":ordinal,"output_sha256":digest.hexdigest()}
            batches.append(row)
            prefix.append((batch,ordinal,digest.hexdigest()))
    if outputs is not None:
        demand(len(outputs) == ordinal, "extra/missing materialized transaction")
    demand(receipt["output_sha256"] == digest.hexdigest() and receipt["output_count"] == ordinal and
           receipt["batch_checkpoints"] == batches, "candidate receipt disagrees with offline native replay")
    result = {"id":replica,"complete_slots":len(decisions),"fast_slots":sum(r["phase"]=="fast" for r in decisions),
            "slow_slots":sum(r["phase"]=="slow" for r in decisions),"first_slot":decisions[0],
            "materialized_headers":count,"transactions":ordinal,"output_sha256":digest.hexdigest()}
    if "origin_stages" in ledger:
        # Only surface the local observer's timing diagnostics after the
        # application sequence has passed native proof and payload replay.
        stages = ledger["origin_stages"]
        demand(outputs is not None and stages["replica"] == replica, "wrong Autobahn timing observer")
        rows = [r for r in ledger["requests"] if ledger["window_start_us"] <= r["scheduled_us"] < ledger["window_end_us"]]
        demand(stages["scheduled"] == len(rows)
               and stages["admitted"] == sum(r["admitted_us"] is not None for r in rows)
               and stages["completed"] == sum(r["materialized_us"] is not None for r in rows),
               "Autobahn timing population differs from observer ledger")
        result["origin_stages"] = stages
    return result,prefix


def merge_decisions(agreed, slots, replica, count):
    """Compare all overlapping decisions, even past the shortest frozen ledger."""
    demand(type(count) is int and count > 0 and len(slots) == count,
           "wrong number of decided Autobahn slots")
    projected = []
    for slot in range(1, count + 1):
        demand(slot in slots and slots[slot][0] == replica, "missing or foreign decided Autobahn slot")
        cut = slots[slot][1]
        demand(isinstance(cut, str) and re.fullmatch(r"[0-9a-f]{64}", cut),
               "invalid native cut projection")
        first, prior = agreed.setdefault(slot, (replica, cut))
        demand(prior == cut, f"conflicting native cuts at slot {slot} on replicas {first} and {replica}")
        projected.append(cut)
    return projected


def main(mode, verifier, input_path, config_json):
    config = json.loads(config_json)
    root = Path(config["directory"]).resolve(strict=True)
    public = root / "threshold-public.json"
    supplied = os.environ.get("DELUGI_AUTOBAHN_THRESHOLD_PUBLIC")
    threshold = supplied is not None
    demand(not any(name in os.environ for name in (
        "DELUGI_AUTOBAHN_THRESHOLD_PRIVATE", "DELUGI_AUTOBAHN_THRESHOLD_METRICS")),
        "offline verification must use only public keys")
    demand(not public.is_symlink() and public.exists() == threshold,
           "threshold verification mode and archive disagree")
    signature_mode = "ed25519"
    key_hash = None
    if threshold:
        demand(public.is_file() and Path(supplied).resolve(strict=True) == public,
               "threshold public keys must accompany the committee")
        data = public.read_bytes()
        key_hash = hashlib.sha256(data).hexdigest()
        schema = json.loads(data)["schema"]
        modes = {"autobahn-threshold-keys-v2":"threshold-bls-v2",
                 "autobahn-threshold-keys-v1":"ed25519+threshold-bls-v1"}
        demand(schema in modes, "unsupported threshold public key schema")
        signature_mode = modes[schema]
    compact_qc = signature_mode == "threshold-bls-v2"
    archive = Path(input_path).resolve(strict=True)
    demand(archive.parent == root, "ledger/index must belong to the configured run")
    if mode == "ledger":
        name = re.fullmatch(r"ledger-(0|[1-9][0-9]*)\.json",archive.name)
        demand(name and int(name[1]) in config["correct"], "unknown correct-authority ledger")
        ids = [int(name[1])]
    else:
        index = load(archive)
        demand(index == {"schema":"autobahn-native-output-v1","profile":config["profile"],"correct":config["correct"],
                         "committee_sha256":config["committee_sha256"]}, "archive index differs from run configuration")
        ids = config["correct"]
    rows = []
    prefixes = []
    # A freeze is local. Verify each observer's complete decision history,
    # including decisions beyond that observer's materialized header prefix.
    agreed = {}
    for i in ids:
        slots = {}
        summary, prefix = replay(verifier,root,i,load(root/f"ledger-{i}.json"),
                                 compact_qc=compact_qc,slot_values=slots)
        cuts = merge_decisions(agreed, slots, i, summary["complete_slots"])
        if mode == "ledger":
            summary["slot_cuts"] = cuts
        rows.append(summary); prefixes.append(prefix)
    longest = max(prefixes,key=len)
    demand(all(p == longest[:len(p)] for p in prefixes), "correct replica native output prefixes diverge")
    if threshold:
        demand(hashlib.sha256(public.read_bytes()).hexdigest() == key_hash, "threshold public keys changed")
    if compact_qc:
        scope = "Compact BLS threshold QCs authenticate the lane cut. Individual QC signer identities are unavailable."
    elif threshold:
        scope = "Native threshold QCs authenticate the lane cut in addition to individual Ed25519 signatures."
    else:
        scope = "Native slot/view/phase signatures exclude the proposal map. Correct observer output prefix agreement is checked separately."
    print(json.dumps({"schema":"autobahn-verified-output-v1","profile":config["profile"],"replicas":rows,
                      "signature_mode":signature_mode,"qc_signer_identities_available":not compact_qc,
                      "threshold_public_sha256":key_hash,
                      "common_batch_prefix":min(map(len,prefixes)),"native_qc_binds_lane_tip_map":threshold,
                      "evidence":"Typed native phase QCs, signed lane header chains, retained worker batch bytes and exact application order.",
                      "scope":scope},
                     sort_keys=True,separators=(",",":")))

if __name__ == "__main__":
    try: main(*sys.argv[1:])
    except (OSError, ValueError, IndexError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as e:
        sys.exit(f"Autobahn evidence verification failed: {e}")
