#!/usr/bin/env python3
"""Reduce a passed, traced, local 20-node Raptr Figure 4 archive offline.

Trust the saved native verifier result and recheck its receipt and file hashes.
This reader does not reverify signatures, replay transactions or validate QCs.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

import raptr_latency_decomposition as stages
import run_raptr_shared_local as native
from run_raptr_sustained import bound_files, journal

MEMBERS = list(range(20))
US = 1_000_000
LEADER_STAGES = ("stored_to_first_selection", "first_to_executing_selection",
                 "executing_selection_to_emission", "emission_to_origin_validation")


class Leaders:
    """Pair each emission with the unique payload selected at that replica and round."""
    def __init__(self):
        self.times = {}
        self.by_block = {}
        self.first = {}
        self.attempts = Counter()

    def add(self, events):
        selected = {}
        for event in events:
            if event["event"] == "proposal_payload_selected":
                if event["round"] in selected:
                    raise ValueError("ambiguous leader selection")
                selected[event["round"]] = event
        for event in events:
            if event["event"] != "proposal_emitted":
                continue
            block = stages.block_key(event)
            r, emitted = block[0], event["at_us"]
            if r in self.times or r not in selected or selected[r]["at_us"] > emitted:
                raise ValueError("ambiguous or missing leader proposal")
            self.times[r] = emitted
            at = selected[r]["at_us"]
            batches = {stages.batch_key(b) for b in selected[r]["batches"]}
            self.by_block[block] = (at, emitted, batches)
            for key in batches:
                self.attempts[key] += 1
                if key not in self.first or (at, emitted, block) < self.first[key]:
                    self.first[key] = (at, emitted, block)

    def split(self, counts):
        sums, excluded = Counter(), Counter()
        covered = later = 0
        for key, weight in counts.items():
            if not isinstance(key, tuple) or key[0] != "leader":
                continue
            _, block, batch, stored, validated = key
            if block not in self.by_block or batch not in self.by_block[block][2]:
                excluded["missing_exact_execution_membership"] += weight
                continue
            selected, emitted, _ = self.by_block[block]
            first, first_emitted, initial = self.first[batch]
            points = (stored, first, selected, emitted, validated)
            if first_emitted > emitted or any(a > b for a, b in zip(points, points[1:])):
                excluded["nonsequential_leader_boundaries"] += weight
                continue
            covered += weight
            later += weight * (initial != block)
            for name, a, b in zip(LEADER_STAGES, points, points[1:]):
                sums[name] += weight * (b - a)
        return dict(covered=covered, exclusions=dict(excluded), executed_on_later_proposal=later,
                    mean_ms={name: sums[name] / (1000 * covered) if covered else None
                             for name in LEADER_STAGES})


def credits(directory, origin):
    """Keep only own first credits, discarding potentially large remote payloads."""
    own = {}
    for output in journal(directory / "output.jsonl", max_rows=900_000):
        for batch in output.pop("batches"):
            for tx in batch.pop("transactions"):
                if tx["own_credit"]:
                    key = tx["request_id"]
                    if (tx["origin"] != origin or not tx["eligible"] or not tx["first_seen"]
                            or key in own):
                        raise ValueError("duplicate or inconsistent origin credit")
                    own[key] = (tx["sequence"], output, batch)
    return own


def summarize(counts, leaders, epoch, start, end):
    times = sorted(t for t in leaders.times.values() if start * US <= t - epoch < end * US)
    n = counts["covered"]
    means = {name: counts[name] / (1000 * n) if n else None for name in stages.STAGES}
    return dict(start_s=start, end_s=end, admitted=counts["admitted"], completed=counts["completed"],
                unmatched=counts["admitted"] - counts["completed"],
                invalid=counts["completed"] - n, covered=n,
                exclusions={k[1]: v for k, v in counts.items() if isinstance(k, tuple) and k[0] == "excluded"},
                mean_stage_ms=means, mean_admission_to_append_ms=sum(means.values()) if n else None,
                inclusion_split=leaders.split(counts),
                proposal_rounds=len(times),
                mean_proposal_interval_ms=(times[-1] - times[0]) / (len(times) - 1) / 1000
                if len(times) > 1 else None)


def analyze(root):
    root = Path(root).resolve()
    summary = native.bounded_json(root / "summary.json", limit=64 * 1024**2)
    config = native.bounded_json(root / "config.json")
    digest = native.sha256(root / "config.json")
    auth = summary.get("authentication", {})
    if (summary.get("status") != "passed" or auth.get("verified") is not True
            or auth.get("verification_scope") != "signed-receipts-and-file-digests-only"
            or auth.get("index_sha256") != native.sha256(root / "archive-index.json")
            or summary["configuration_sha256"] != digest
            or config["deployment_profile"] != "loopback-figure4-n20-v1"
            or len(config["addresses"]) != 20):
        raise ValueError("expected a passed Figure 4 run with native receipt verification")
    verified = stages.authentication_map(auth, MEMBERS)
    limit = (config.get("latency_trace") or {}).get("max_events")
    if type(limit) is not int or limit <= 0:
        raise ValueError("run requires --trace")
    epoch, split, end = summary["epoch_us"], summary["fault_at_s"], summary["duration_s"]
    if not 0 < split < end or end * 1000 != config["measurement_duration_ms"]:
        raise ValueError("invalid measurement windows")
    replicas = root / "replicas"
    files = bound_files(config, MEMBERS, replica_directory=replicas)
    pre, post, leaders = Counter(), Counter(), Leaders()
    not_admitted = late = 0
    for origin in MEMBERS:
        directory = replicas / f"node-{origin}"
        receipt = directory / "final.json"
        signed = native.bounded_json(receipt)
        body = signed["body"]
        if (verified[str(origin)]["receipt_sha256"] != files[str(receipt)]["sha256"]
                or signed["signer"] != origin or body["id"] != origin or body["epoch_us"] != epoch
                or body["configuration_sha256"] != digest or body["run_id"] != config["run_id"]
                or body["status"] != "completed" or body.get("error") is not None):
            raise ValueError("failed or mismatched signed receipt")
        trace = native.bounded_json(directory / "latency-trace.json", limit=1024**3)
        if (trace["replica"] != origin or trace["clock"] != "CLOCK_MONOTONIC"
                or trace["schema"] != "raptr-latency-trace-v1" or trace["run_id"] != config["run_id"]
                or trace["configuration_sha256"] != digest or trace["max_events"] != limit
                or trace["dropped"] != 0 or len(trace["events"]) > limit):
            raise ValueError("incomplete or mismatched latency trace")
        indexed = stages.indexes(trace["events"])
        leaders.add(trace["events"])
        own = credits(directory, origin)
        for request in journal(directory / "requests.jsonl", max_line=16384):
            match = own.pop(request["request_id"], None)
            if match is not None:
                sequence, output, batch = match
                if (sequence != request["sequence"] or output["append_us"] != request["first_materialized_us"]
                        or output["event"] != request["first_materialized_event"]
                        or request["admitted_us"] is None):
                    raise ValueError("origin request and output disagree")
            elif request["first_materialized_us"] is not None:
                raise ValueError("missing origin credit")
            if request["admitted_us"] is None:
                not_admitted += 1
                continue
            at = stages.timestamp(request["admitted_us"]) - epoch
            if at < 0:
                raise ValueError("admission before load")
            if at >= end * US:
                late += 1
                continue
            counts = pre if at < split * US else post
            counts["admitted"] += 1
            if match is None:
                continue
            counts["completed"] += 1
            try:
                values, _, _ = stages.request_stages(request, output, batch, indexed)
            except ValueError as exc:
                counts["excluded", str(exc)] += 1
                continue
            counts["covered"] += 1
            counts.update(dict(zip(stages.STAGES, values, strict=True)))
            stored = request["admitted_us"] + values[0]
            counts["leader", stages.block_key(output["block"]), stages.batch_key(batch["key"]),
                   stored, stored + values[1]] += 1
        if own:
            raise ValueError("origin credits outside request cohort")
    return dict(schema="figure4-raptr-stages-v1", run_id=config["run_id"],
                configuration_sha256=digest, fault_at_s=split, loss=summary["loss"],
                not_admitted=not_admitted, late_admissions=late,
                cohort="Origin admissions in [start,end), including outputs in drain. "
                       "Stage means cover only exact, sequential origin traces. "
                       "Inclusion split uses the first emitted proposal selecting the exact batch "
                       "and the executing block on one host clock. Batch attempts include drain.",
                batches_by_proposal_count=dict(sorted(Counter(leaders.attempts.values()).items())),
                full=summarize(pre + post, leaders, epoch, 0, end),
                pre=summarize(pre, leaders, epoch, 0, split), post=summarize(post, leaders, epoch, split, end))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = analyze(args.directory)
    if args.output:
        native.atomic_json(args.output, report)
    else:
        print(json.dumps(report, indent=2))
