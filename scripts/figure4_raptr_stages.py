#!/usr/bin/env python3
"""Reduce a passed, traced, local 20-node Raptr Figure 4 archive offline.

Trust the saved native verifier result and recheck its receipt and file hashes.
This reader does not reverify signatures, replay transactions or validate QCs.
"""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import statistics

import raptr_latency_decomposition as stages
import raptr_trace
import run_raptr_shared_local as native
from run_raptr_sustained import bound_files, journal

MEMBERS = list(range(20))
US = 1_000_000
LEADER_STAGES = ("stored_to_first_selection", "first_to_executing_selection",
                 "executing_selection_to_emission", "emission_to_origin_validation")


class Intervals:
    """Transaction-weighted observations. A path needs every boundary in order."""
    def __init__(self, *names):
        self.samples = {name: Counter() for name in names}
        self.excluded = Counter()
        self.covered = 0

    def observe(self, weight, *points):
        if None in points:
            self.excluded["missing_boundary"] += weight
            return False
        if any(a > b for a, b in zip(points, points[1:])):
            self.excluded["nonsequential_boundaries"] += weight
            return False
        for sample, a, b in zip(self.samples.values(), points[:-1], points[1:], strict=True):
            sample[b - a] += weight
        self.covered += weight
        return True

    def report(self):
        out = dict(eligible=self.covered + sum(self.excluded.values()),
                   covered=self.covered, exclusions=dict(self.excluded),
                   mean_ms={}, p50_ms={}, p95_ms={})
        for name, sample in self.samples.items():
            out["mean_ms"][name] = (sum(t * n for t, n in sample.items()) / (1000 * self.covered)
                                    if self.covered else None)
            seen = 0
            out["p50_ms"][name] = out["p95_ms"][name] = None
            for t, n in sorted(sample.items()):
                for p in (50, 95):
                    if 100 * seen < p * self.covered <= 100 * (seen + n):
                        out[f"p{p}_ms"][name] = t / 1000
                seen += n
        return out


def link_comparison(path, stage, nominal_ms):
    """Nominal delay comes from summary metadata, outside the signed traces."""
    if not path["covered"] or nominal_ms is None:
        return None
    nominal = nominal_ms / path["covered"]
    return dict(mean_configured_ms=nominal, mean_excess_ms=path["mean_ms"][stage] - nominal)


def _capture_leader_events(db, events):
    """Save only the extra Figure 4 observations in the per-replica temp DB."""
    db.execute('CREATE TABLE leader(at BLOB, event TEXT)')
    for event in events:
        if event['event'] in stages.DELTA_EVENTS:
            stamp = stages.timestamp(event['at_us']).to_bytes(8, 'big')
            db.execute('INSERT INTO leader VALUES (?,?)', (stamp, json.dumps(event)))
        yield event


def _leader_events(db):
    # Observer lock acquisition can reorder concurrent events in the file.
    for event, in db.execute('SELECT event FROM leader ORDER BY at, rowid'):
        yield json.loads(event)


class Leaders:
    """Pair each emission with the unique payload selected at that replica and round."""
    def __init__(self, one_way_ms=None):
        if one_way_ms is not None and (
                not isinstance(one_way_ms, list) or len(one_way_ms) != len(MEMBERS)
                or any(not isinstance(row, list) or len(row) != len(MEMBERS)
                       or row[i] != 0 or any(type(d) not in (int, float)
                                            or not math.isfinite(d) or d < 0 for d in row)
                       for i, row in enumerate(one_way_ms))):
            raise ValueError("invalid Figure 4 one-way delay matrix")
        self.one_way_ms = one_way_ms
        self.times = {}
        self.by_block = {}
        self.first = {}
        self.attempts = Counter()
        self.proofs = {}
        self.pulls = {}
        self.received = {}
        self.queued = {}
        self.broadcasts = {}
        self.votes = {}

    def add(self, db, replica):
        selected = {}
        for event in _leader_events(db):
            if event["event"] == "proposal_payload_selected":
                if event["round"] in selected:
                    raise ValueError("ambiguous leader selection")
                selected[event["round"]] = event
        # Other replicas' batch ingress is irrelevant to this leader's selections.
        local = {stages.batch_key(b) for e in selected.values() for b in e["batches"]}
        for event in _leader_events(db):
            kind, at = event["event"], event["at_us"]
            if kind == "batch_broadcast":
                self.broadcasts.setdefault((replica, stages.batch_key(event["batch"])), at)
            elif kind in ("batch_received", "batch_queued"):
                batch = stages.batch_key(event["batch"])
                if batch in local:
                    if kind == "batch_received":
                        self.received.setdefault((replica, batch), at)
                    else:
                        self.queued.setdefault((replica, batch), event)
            elif kind == "proposal_pull_started":
                self.pulls.setdefault((replica, event["round"]), event)
            elif kind in ("qc_vote_sent", "cc_vote_sent"):
                if event["peer"] != replica:
                    raise ValueError("wrong local vote sender")
                self.votes.setdefault((replica, stages.block_key(event), kind), event)
            if kind != "proposal_emitted":
                continue
            block = stages.block_key(event)
            r, emitted = block[0], event["at_us"]
            if (r % len(MEMBERS) != replica or r in self.times or r not in selected
                    or selected[r]["at_us"] > emitted):
                raise ValueError("ambiguous or missing leader proposal")
            self.times[r] = emitted
            at = selected[r]["at_us"]
            # Native Payload::all() yields proofs before optimistic sub-blocks.
            keys = [stages.batch_key(b) for b in selected[r]["batches"]]
            self.proofs[block] = set(keys[:selected[r]["proof_count"]])
            batches = set(keys)
            self.by_block[block] = (at, emitted, batches, replica)
            for key in batches:
                self.attempts[key] += 1
                if key not in self.first or (at, emitted, block) < self.first[key]:
                    self.first[key] = (at, emitted, block)

    def split(self, counts):
        sums, excluded = Counter(), Counter()
        covered = later = 0
        batch_path = Intervals("stored_to_broadcast", "broadcast_to_leader_receipt",
                               "leader_receipt_to_queue", "leader_queue_to_selection")
        age = Intervals("remaining_minimum_age")
        proposal = Intervals("emission_to_origin_validation", "validation_to_commit")
        votes = Intervals("validation_to_first_qc_send", "first_qc_send_to_cc_send",
                          "cc_send_to_commit")
        first_proofs = executing_proofs = partial = 0
        forward = reverse = 0 if self.one_way_ms is not None else None
        for key, weight in counts.items():
            if not isinstance(key, tuple) or key[0] != "leader":
                continue
            _, block, batch, stored, validated, origin, commit = key
            if block not in self.by_block or batch not in self.by_block[block][2]:
                excluded["missing_exact_execution_membership"] += weight
                continue
            selected, emitted, _, executing_leader = self.by_block[block]
            first, first_emitted, initial = self.first[batch]
            points = (stored, first, selected, emitted, validated)
            if first_emitted > emitted or any(a > b for a, b in zip(points, points[1:])):
                excluded["nonsequential_leader_boundaries"] += weight
                continue
            covered += weight
            later += weight * (initial != block)
            for name, a, b in zip(LEADER_STAGES, points, points[1:]):
                sums[name] += weight * (b - a)

            leader = self.by_block[initial][3]
            first_proofs += weight * (batch in self.proofs[initial])
            executing_proofs += weight * (batch in self.proofs[block])
            broadcast = self.broadcasts.get((origin, batch))
            received = self.received.get((leader, batch))
            queue = self.queued.get((leader, batch), {})
            if batch_path.observe(weight, stored, broadcast, received, queue.get("at_us"), first):
                if self.one_way_ms is not None:
                    forward += weight * self.one_way_ms[origin][leader]
                # The age filter applies only to optimistic batches. Its clock
                # is wall time, never subtracted from a monotonic timestamp.
                if batch not in self.proofs[initial]:
                    pull = self.pulls.get((leader, initial[0]), {})
                    minimum = pull.get("minimum_batch_age_us")
                    elapsed = queue["observer_wall_us"] - queue["creation_wall_us"]
                    if minimum is None or pull["at_us"] > first:
                        age.excluded["missing_valid_age_policy"] += weight
                    elif elapsed < 0:
                        age.excluded["inverted_wall_clock"] += weight
                    else:
                        age.observe(weight, 0, max(0, minimum - elapsed))

            if proposal.observe(weight, emitted, validated, commit) and self.one_way_ms is not None:
                reverse += weight * self.one_way_ms[executing_leader][origin]
            qc = self.votes.get((origin, block, "qc_vote_sent"), {})
            cc = self.votes.get((origin, block, "cc_vote_sent"), {})
            if votes.observe(weight, validated, qc.get("at_us"), cc.get("at_us"), commit):
                partial += weight * (qc["prefix"] < 8)
        batch_stats, proposal_stats = batch_path.report(), proposal.report()
        batch_stats["link"] = link_comparison(batch_stats, "broadcast_to_leader_receipt", forward)
        batch_stats["optimistic_age_at_queue"] = age.report()
        proposal_stats["link"] = link_comparison(proposal_stats, "emission_to_origin_validation", reverse)
        return dict(covered=covered, exclusions=dict(excluded), executed_on_later_proposal=later,
                    first_selection_proofs=first_proofs, executing_selection_proofs=executing_proofs,
                    first_batch_path=batch_stats, executing_proposal_path=proposal_stats,
                    origin_vote_path=dict(votes.report(), first_qc_partial=partial),
                    mean_ms={name: sums[name] / (1000 * covered) if covered else None
                             for name in LEADER_STAGES})


def credits(directory, origin, db=None, max_bytes=4*1024**3):
    """Use the temporary DB during replay. Preserve the standalone mapping API."""
    outputs = journal(directory / "output.jsonl", max_rows=900_000, max_bytes=max_bytes)
    if db is not None:
        return raptr_trace.Credits(db, outputs, origin)
    own = {}
    for output in outputs:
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


def adapter_profile(profiles):
    """Merge signed histograms without treating cumulative work as request latency."""
    if not profiles:
        return None  # Older trace archives lack adapter measurements.
    if len(profiles) != len(MEMBERS):
        raise ValueError("partial adapter profile coverage")
    keys = {(kind, stage) for p in profiles for kind, stages_ in p.items() for stage in stages_}
    measurements = {}
    for kind, stage in sorted(keys):
        rows = [p.get(kind, {}).get(stage) for p in profiles]
        sums = [row["sum_ns"] if row else 0 for row in rows]
        bins = [0] * 32
        for row in filter(None, rows):
            if (len(row["log2_us"]) != len(bins)
                    or any(type(v) is not int or v < 0 for v in row["log2_us"])
                    or sum(row["log2_us"]) != row["count"]):
                raise ValueError("invalid adapter histogram")
            for i, value in enumerate(row["log2_us"]):
                bins[i] += value
        n = sum(bins)
        if not n:
            raise ValueError("empty adapter histogram")
        i = next(i for i in range(len(bins)) if 100 * sum(bins[:i+1]) >= 95 * n)
        measurements.setdefault(kind, {})[stage] = dict(
            samples=n, replicas=sum(bool(r) for r in rows), mean_ms=sum(sums) / (n * 1e6),
            p95_upper_ms=(2**i / 1000 if i < 31 else None),
            max_ms=max(r["max_ns"] for r in rows if r) / 1e6,
            median_replica_seconds=statistics.median(sums) / 1e9)
    return dict(scope="Wall time from arm through freeze including drain. Queue starts at "
                      "authenticated receipt. QS overlap counts the last 1024 serial QS message "
                      "service intervals within each consensus wait. Durations include scheduling. "
                      "Means are pooled by operation, p95 is a strict bin upper bound, and cumulative "
                      "seconds are median across all replicas including those with zero samples.",
                measurements=measurements)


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
    pre, post, leaders = Counter(), Counter(), Leaders(summary.get("one_way_ms"))
    profiles = []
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
        with raptr_trace.storage() as db:
            path = directory / "latency-trace.json"
            with raptr_trace.read(path, config, digest, origin, files[str(path)], legacy_limit=1024**3) as trace:
                indexed = stages.indexes(_capture_leader_events(db, trace["events"]), db)
            if "adapter_profile" in trace:
                profiles.append(trace["adapter_profile"]["measurements"])
            leaders.add(db, origin)
            own = credits(directory, origin, db, config.get("limits", {}).get("max_journal_bytes", 4*1024**3))
            for request in journal(directory / "requests.jsonl", max_line=16384):
                match = own.take(request["request_id"])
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
                validated = stored + values[1]
                counts["leader", stages.block_key(output["block"]), stages.batch_key(batch["key"]),
                       stored, validated, origin, validated + values[2]] += 1
            if own:
                raise ValueError("origin credits outside request cohort")
    return dict(schema="figure4-raptr-stages-v1", run_id=config["run_id"],
                configuration_sha256=digest, fault_at_s=split, loss=summary["loss"],
                not_admitted=not_admitted, late_admissions=late,
                adapter_profile=adapter_profile(profiles),
                cohort="Origin admissions in [start,end), including outputs in drain. "
                       "Stage means cover only exact, sequential origin traces. "
                       "Inclusion split uses the first emitted proposal selecting the exact batch "
                       "and the executing block on one host clock. Batch attempts include drain.",
                path_scope="Paths independently subset inclusion_split.covered, weighted by credited "
                           "transactions. Percentiles use nearest ranks among covered observations. "
                           "Local vote sends may follow a relayed QC and only mark observed order. "
                           "Age estimates cover queued optimistic first selections only, using the "
                           "leader's pull policy and observed wall age. Link excess subtracts the "
                           "directed one_way_ms in the unsigned summary and includes host work, "
                           "verification, queueing and possible repair.",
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
