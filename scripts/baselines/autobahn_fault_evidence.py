"""Join a finite native process pause with authenticated slot evidence and local application records."""
import base64
import json
import re
from pathlib import Path
import subprocess


def summarize(directory, verifier, profile, correct, paused, signals, *, env=None, compact_qc=False):
    root = Path(directory)
    committee = json.loads((root / "committee.json").read_bytes())
    members = sorted(base64.b64decode(pk, validate=True) for pk in committee["authorities"])
    absent_key = base64.b64decode(json.loads((root/"keys"/f"key-{paused}.json").read_bytes())["name"], validate=True)
    rank = members.index(absent_key)
    first, last = signals["paused_us"],signals["resumed_us"]
    out = {"profile":profile,"paused_id":paused,"start_us":first,"end_us":last,"replicas":[],
           "qc_signer_identities_available":not compact_qc}
    if compact_qc:
        out["scope"] = ("Compact threshold QCs reveal no individual signers. Post-resume slot completion "
                        "measures observer progress and cannot establish when the paused replica resumed voting.")
    for replica in correct:
        log = root / f"observer-{replica}/primary/slots.jsonl"
        completion = {}
        for line in log.read_bytes().splitlines():
            row = json.loads(line)
            if row["event"]=="complete":
                completion[row["slot"]]=row["ordered_us"]
        result = subprocess.run([verifier, root/"committee.json", root/f"observer-{replica}/proofs"],
                                check=True, capture_output=True,text=True,env=env)
        timeouts = {}
        for match in re.finditer(r"Timeout reached for slot (\d+), view (\d+)", (root/f"primary-{replica}.log").read_text()):
            timeouts.setdefault(int(match[1]), set()).add(int(match[2]))
        recovery_after_timeout = []
        recovered = []
        affected = []
        incomplete_fast_quorum = []
        first_postresume = []
        first_pause_slow = []
        first_pause_view_change = []
        after = 0
        for line in result.stdout.splitlines():
            if not line.startswith("S "):continue
            _,slot,view,phase,keys=line.split(" ")
            if (keys == "threshold") != compact_qc:
                raise ValueError("native QC signer projection differs from signature mode")
            slot,view=int(slot),int(view)
            time=completion.get(slot)
            if time is None or time<first: continue
            if time>=last: after+=1
            signed=None if compact_qc else absent_key.hex() in keys.split(",")
            entry={"slot":slot,"view":view,"phase":phase,"completed_us":time}
            if first <= time < last and phase=="slow":
                if not first_pause_slow: first_pause_slow.append(entry)
                if signed is False and not incomplete_fast_quorum: incomplete_fast_quorum.append(entry)
            if first <= time < last and (slot+1)%len(members)==rank and view>1:
                if not first_pause_view_change: first_pause_view_change.append(entry)
                if signed is False and not affected: affected.append(entry)
            if time>=last:
                if not first_postresume: first_postresume.append(entry)
                if signed and not recovered: recovered.append(entry)
            if (time>=last and (slot+1)%len(members)==rank and view>1 and 1 in timeouts.get(slot,set())
                    and not recovery_after_timeout):
                recovery_after_timeout.append({**entry,"recorded_timeout_views":sorted(timeouts[slot]),
                                               "signed_by_resumed_node":signed})
        ledger=json.loads((root/f"ledger-{replica}.json").read_bytes())
        arrivals=[r for r in ledger["requests"] if r.get("admitted_us") is not None and first<=r["admitted_us"]<last]
        joined=[r for r in arrivals if r.get("materialized_us") is not None and r["materialized_us"]>=last]
        out["replicas"].append({"id":replica,
                                "first_view_change_without_paused_initial_leader":None if compact_qc else affected,
                                "first_postresume_qc_for_timed_out_paused_leader_slot":recovery_after_timeout,
                                "first_verified_slow_qc_during_pause_without_paused_signer":None if compact_qc else incomplete_fast_quorum,
                                "first_postresume_qc_with_paused_signer":None if compact_qc else recovered,
                                "first_postresume_qc":first_postresume,
                                "first_verified_slow_qc_during_pause":first_pause_slow,
                                "first_view_change_during_pause_for_paused_leader_slot":first_pause_view_change,
                                "postresume_slots":after,
                                "local_requests_admitted_during_pause":len(arrivals),
                                "pause_requests_delivered_after_resume":len(joined),
                                "example":{k:joined[0][k] for k in ("request_id","admitted_us","materialized_us")} if joined else None})
    return out
