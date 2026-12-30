#!/usr/bin/env python3
"""Join a local Delugi delay/control trial to its signed producer height and observed frontiers."""
import argparse
import json
from collections import Counter
from pathlib import Path
from figure4_loss import verify
from figure4_robustness import sha


def read_trial(folder):
    summary = json.loads((folder / "summary.json").read_bytes())
    log = json.loads(json.dumps(verify(folder / "omission")))
    if (summary["status"] != "passed" or not summary["trace"] or summary["loss"]
            or log != summary["omissions"] or log["publication_kind"] != "BATCH"
            or log["profile"] != "publication-v2" or summary["delay_ms"] * 1000 != log["delay_us"]
            or log["early_peer"] != summary["target_leader"]
            or sha(folder / "origins.csv.gz") != summary["origins_sha256"]
            or sha(folder / "config.json") != summary["config_sha256"]):
        raise ValueError("inconsistent trial metadata")
    config = json.loads((folder / "config.json").read_bytes())
    if (config["ordering_mode"] != "recovery" or config["resource_profile"] != "local-figure4-n20-v1"
            or len(config["public_keys"]) != 20):
        raise ValueError("expected 20-member local recovery trial")
    manifest = json.loads((folder / "manifests.json").read_bytes())
    h, digest = log["target_key"].split("-")
    height = int(h)
    producer = summary["sender"]
    due = log["target_us"] + log["delay_us"]
    rows, copies, inputs, digests = [], [], [], {}
    for member in range(20):
        f = folder / f"causal/replica-{member}.json"
        digests[str(member)] = sha(f)
        trace = json.loads(f.read_bytes())
        start = manifest[str(member)]["body"]["start_elapsed_us"]
        if (trace["replica"] != member or trace["dropped"] or trace["run_error"]
                or trace["detail_stride"] != 1 or trace["schema"] != "delugi-causal-trace-v2"
                or trace["events"][0]["detail"]["instance"] != config["instance"]
                or manifest[str(member)]["body"]["instance"] != config["instance"]
                or dict(Counter(e["event"] for e in trace["events"])) != trace["counts"]):
            raise ValueError(f"incomplete or unrelated trace for {member}")
        sent = {}
        data = dict(replica=member, first_observed_us=None, materialized_us=None)
        for e in trace["events"]:
            name, detail, r, t = e["event"], e["detail"], e["round"], e["at_us"] - start
            if name in ("batch_stored", "batch_sealed", "batch_materialized"):
                if (detail["producer"], detail["height"]) != (producer, height):
                    continue
                if bytes(detail["exact_batch_id"]).hex() != digest:
                    raise ValueError("inconsistent target batch digest")
                if name == "batch_materialized":
                    if data["materialized_us"] is not None:
                        raise ValueError("multiple materializations")
                    data.update(materialized_us=t, materialized_round=r)
                else:
                    copies.append(dict(observer=member, event=name, at_us=t,
                                       peer=detail.get("peer"), inserted=detail.get("inserted")))
            elif name == "observation_fixed" and detail["heights"][producer] >= height:
                if data["first_observed_us"] is None:
                    data.update(first_observed_us=t, first_observed_round=r)
            elif name == "ordering_outbox" and detail["kind"] == "PROPOSE":
                sent[r] = t
            elif name == "input_membership" and log["target_us"] - 500_000 <= t < due + 6_000_000:
                if (r - 1) % 20 != member:
                    raise ValueError("unexpected round leader")
                targets, bases = detail["target_heights"], detail["frontier_heights"]
                if len(targets) != 20 or any(c["height"] != targets[i]
                                              for i,c in enumerate(detail["selected_checkpoints"])):
                    raise ValueError("checkpoint and target heights disagree")
                pool = {row["signer"]: row["heights"][producer] for row in detail["pool"]}
                inputs.append(dict(round=r, leader=member, selected_us=t, source_heights=pool,
                                   source_support=sum(hh >= height for hh in pool.values()),
                                   targets=targets, source_target=targets[producer],
                                   includes_height=targets[producer] >= height,
                                   other_advanced=sum(i != producer and x > bases[i] for i,x in enumerate(targets))))
        for row in inputs:
            if row["leader"] == member:
                row["proposal_us"] = sent.get(row["round"])
        rows.append(data)
    inputs.sort(key=lambda i: i["round"])
    if sum(c["event"]=="batch_sealed" and c["observer"]==producer for c in copies) != 1:
        raise ValueError("missing exact seal")
    during = [i for i in inputs if i["proposal_us"] is not None
              and log["target_us"] <= i["proposal_us"] < due]
    return dict(schema="delugi-frontier-audit-v1", summary_sha256=sha(folder / "summary.json"),
                causal_sha256=digests, target=log["target_key"], producer=producer,
                intended_leader=log["early_peer"], publication_us=log["target_us"], hold_deadline_us=due,
                first_including_round=next((i["round"] for i in inputs if i["proposal_us"] is not None
                                            and i["includes_height"]), None),
                proposals_during_hold=len(during),
                advanced_others_without_target=sum(i["other_advanced"]>0 and not i["includes_height"] for i in during),
                copies=copies, observations=rows, inputs=inputs,
                scope="Same-identity joins on the honest producer chain. Times are local relative to each "
                      "replica's load epoch. A stored suffix can arrive by repair. No repair source inferred.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = read_trial(args.folder)
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2)
    print({k:report[k] for k in ("first_including_round", "proposals_during_hold", "advanced_others_without_target")})
