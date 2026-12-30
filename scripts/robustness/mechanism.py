"""Join the B trial summaries with the frontier and prefix trace audits."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

if __package__:
    from .reduce import require, write_csv
else:
    from reduce import require, write_csv


def initial_view(appearance, threshold):
    decision = appearance["local_qc_at_cc_vote"][0]
    votes = sorted(decision["prefixes"].values(), reverse=True)
    index = appearance["subblock"]
    supporters = sum(p > index for p in votes)
    require(0 <= index < 8 and len(votes) >= 14 and len(votes) == decision["received_qc_voters"]
            and supporters == decision["received_supporters"]
            and votes[threshold-1] == decision["observed_prefix"] == decision["voted_prefix"],
            "initial local vote view does not explain prefix")
    return len(votes), supporters


def prefixes(item, threshold):
    a = item["appearances"][0]
    voters, supporting = initial_view(a, threshold)
    for replica in range(20):
        local = [e for e in a["commits"] if e["replica"]==replica]
        first, = [e for e in local if e["initial"]]
        complete = min((e["at_us"] for e in local if e["to_prefix"] == 8), default=None)
        start = first["at_us"]
        require(start >= a["emitted_us"] and (complete is None or start <= complete),
                "invalid local commit sequence")
        yield dict(replica=replica, leader=a["leader"], round=a["round"],
                   rank=a["subblock"]+1, first_prefix=first["to_prefix"],
                   initial_ms=(start-a["emitted_us"])/1000,
                   full_ms=None if complete is None else (complete-a["emitted_us"])/1000,
                   extension_ms=None if complete is None else (complete-start)/1000,
                   first_cc_voter=a["local_qc_at_cc_vote"][0]["replica"],
                   received=voters, supporting=supporting, required=threshold,
                   sent_by_cc=a["supporters_by_first_cc_vote"],
                   other_txs_after_first=a["other_origin_stored_then_materialized"])


def proposals(a):
    target = int(a["target"].split("-")[0])
    for i in a["inputs"]:
        t = i["proposal_us"]
        if t is None:
            continue
        count = sum(h >= target for h in i["source_heights"].values())
        require(count == i["source_support"] and (i["source_target"] >= target) == i["includes_height"]
                and 0 <= i["other_advanced"] <= 19, "inconsistent frontier")
        yield dict(round=i["round"], leader=i["leader"], time_s=(t-a["publication_us"])/1e6,
                   during=int(a["publication_us"] <= t < a["hold_deadline_us"]),
                   supporters=count, other_advanced=i["other_advanced"],
                   included=int(i["includes_height"]))


def export(folder, audits):
    frontiers, votes = [], []
    with (folder/"trials.csv").open(newline="") as f:
        paired = [r for r in csv.DictReader(f) if r["experiment"]=="delay"]
    require(sorted((r["protocol"],r["case"]) for r in paired) ==
            [(p,c) for p in ("Delugi","Raptr") for c in ("control","delay")],
            "expected one pair of each protocol")
    for t in paired:
        is_delugi = t["protocol"] == "Delugi"
        suffix = "-frontier.json" if is_delugi else "-prefix.json"
        blob = (audits / (t["trial"]+suffix)).read_bytes()
        a = json.loads(blob)
        require(a["summary_sha256"] == t["summary_sha256"] and a["intended_leader"]==int(t["early_peer"]),
                "audit refers to different trial")
        key = dict(trial=t["trial"], case=t["case"], audit_sha256=hashlib.sha256(blob).hexdigest())
        if is_delugi:
            require(a["publication_us"]==int(t["target_us"]) and
                    a["hold_deadline_us"]-a["publication_us"]==round(float(t["delay_ms"])*1000),
                    "wrong Delugi target")
            frontiers.extend({**key,**r} for r in proposals(a))
        else:
            require(a["target"]["publication_us"] == int(t["target_us"]) and
                    a["storage_threshold"]==7, "wrong Raptr target")
            item, = a["batches"]
            votes.extend({**key,**r} for r in prefixes(item, a["storage_threshold"]))
    write_csv(folder/"frontiers.csv",frontiers)
    write_csv(folder/"prefixes.csv",votes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--audits", type=Path, required=True)
    args = parser.parse_args()
    export(args.data, args.audits)
