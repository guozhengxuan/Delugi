#!/usr/bin/env python3
"""Offline publication-to-prefix audit for one local Raptr Figure 4 trial.

Trust the saved native receipt verifier verdict and recheck the file hashes.
Traces expose votes and native commit events, not signed QC/CC transcripts.
All times in the report are microseconds relative to the common load epoch.
"""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path

import figure4_loss
import raptr_trace
import run_raptr_shared_local as native
from raptr_latency_decomposition import authentication_map, batch_key, block_key, section_key
from run_raptr_sustained import bound_files, journal

MEMBERS = list(range(20))
SUBBLOCKS = 8
STORAGE = 7
VOTES = ("qc_vote_sent", "qc_vote_received", "cc_vote_sent", "cc_vote_received")


def targets(path, sender):
    """One target publication may carry multiple batch digests."""
    rows = {}
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            if not int(row["target"]):
                continue
            peer = int(row["peer"])
            if (row["kind"] != "QS_BATCH" or peer == sender or peer not in MEMBERS
                    or peer in rows or int(row["omitted"])):
                raise ValueError("invalid or repeated target publication")
            rows[peer] = row
    if not rows:
        return None
    first = next(iter(rows.values()))
    if (set(rows) != set(MEMBERS) - {sender}
            or any((r["key"], r["txs"]) != (first["key"], first["txs"]) for r in rows.values())):
        raise ValueError("target copies do not identify one complete publication")
    digests = [native.hex_hash(d) for d in first["key"].split("+")]
    if len(set(digests)) != len(digests):
        raise ValueError("duplicate batch in target")
    return dict(digests=digests, txs=int(first["txs"]), sender=sender,
                publication_us=min(int(row["elapsed_us"]) for row in rows.values()),
                delay_us={peer: int(row["delay_us"]) for peer, row in rows.items()})


def read_trial(omission, expected, leader):
    if json.loads(json.dumps(figure4_loss.verify(omission))) != expected:
        raise ValueError("publication ledger disagrees with summary")
    with (omission / "schedule.txt").open() as stream:
        fields = stream.readline().split()
    if fields[0] != "publication-v2" or len(fields) != 7 or int(fields[4]) != 0:
        raise ValueError("requires a publication-only delay trial or matched no-impairment control")
    sender, intended, delay = int(fields[3]), int(fields[5]), int(fields[6])
    if leader is not None and leader != intended:
        raise ValueError("requested leader differs from the schedule")
    target = targets(omission / f"replica-{sender}.csv", sender)
    if target:
        if any(us != (0 if peer == intended else delay) for peer, us in target["delay_us"].items()):
            raise ValueError("target delay differs from the schedule")
        accepted = {}
        with (omission / f"release-{sender}.csv").open(newline="") as stream:
            for row in csv.DictReader(stream):
                peer = int(row["peer"])
                if peer in accepted or row["key"] != "+".join(target["digests"]):
                    raise ValueError("duplicate or unrelated publication release")
                accepted[peer] = int(row["elapsed_us"])
        if set(accepted) != {peer for peer, us in target["delay_us"].items() if us > 0}:
            raise ValueError("incomplete delayed publication release")
        target["transport_accepted_us"] = accepted
    return intended, target


def sections(selection):
    """Use observed native boundaries. Check the pinned QS ceil-split rule."""
    keys = [batch_key(b) for b in selection["batches"]]
    proof_count = native.uint(selection["proof_count"], "proof count", len(keys))
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate native batch in proposal")
    size, extra = divmod(len(keys) - proof_count, SUBBLOCKS)
    sizes = [size + int(i < extra) for i in range(SUBBLOCKS)]
    if selection.get("subblock_sizes", sizes) != sizes:
        raise ValueError("subblock sizes disagree with pinned Quorum Store split")
    return dict(zip(keys, [-1] * proof_count + [i for i, n in enumerate(sizes) for _ in range(n)],
                    strict=True))


def prefix_evidence(events, index):
    """Count distinct sent QC votes supporting subblock index through each cutoff."""
    votes = {kind: [] for kind in VOTES}
    commits = []
    heard = defaultdict(dict)
    histories = []
    for at, replica, event in sorted(events, key=lambda item: item[:2]):
        kind = event["event"]
        if kind in VOTES:
            signer = native.uint(event["peer"], "peer", len(MEMBERS) - 1)
            if kind.endswith("_sent") and signer != replica:
                raise ValueError("invalid local vote sender")
            prefix = native.uint(event["prefix"], "vote prefix", SUBBLOCKS)
            votes[kind].append([at, replica, signer, prefix])
            # A remote validator may already have *sent* a revision without it
            # having reached the deciding observer. Retain both perspectives.
            if kind == "qc_vote_received":
                heard[replica][signer] = max(prefix, heard[replica].get(signer, 0))
            elif kind == "cc_vote_sent":
                local = heard[replica]
                ordered = sorted(local.values(), reverse=True)
                observed_prefix = ordered[STORAGE - 1] if len(local) >= 14 else None
                histories.append(dict(replica=replica, at_us=at, voted_prefix=prefix,
                                      received_qc_voters=len(local), observed_prefix=observed_prefix,
                                      received_supporters=sum(p > index for p in ordered) if index >= 0 else None,
                                      prefixes=dict(local)))
        elif kind == "committed":
            start = native.uint(event["from_prefix"], "commit start", SUBBLOCKS)
            end = native.uint(event["to_prefix"], "commit end", SUBBLOCKS)
            if (event["include_proofs"] and start) or (not event["include_proofs"] and end <= start):
                raise ValueError("invalid native commit slice")
            commits.append(dict(at_us=at, replica=replica, initial=event["include_proofs"],
                                from_prefix=start, to_prefix=end))
    first = next((c for c in commits if c["initial"]), None)
    first_cc = next(iter(votes["cc_vote_sent"]), None)

    def support(at):
        if at is None or index == -1:
            return None
        return len({voter for t, _, voter, p in votes["qc_vote_sent"] if t <= at and p > index})

    first_prefix = first["to_prefix"] if first else None
    if index < 0:
        outcome = "proof_inclusion" if first else "proof_selected_without_observed_commit"
    elif not first:
        outcome = "no_observed_commit"
    elif first_prefix < index:
        outcome = "earlier_gap"
    elif first_prefix == index:
        outcome = "truncated_at_target_subblock"
    else:
        outcome = "covered_by_first_prefix"
    return dict(outcome=outcome, first_commit=first, commits=commits,
                local_qc_at_cc_vote=histories,
                supporters_by_first_cc_vote=support(first_cc[0] if first_cc else None),
                supporters_by_first_commit=support(first["at_us"] if first else None),
                same_block_extension_covers_target=any(not c["initial"] and c["to_prefix"] > index
                                                       and c["from_prefix"] <= index for c in commits),
                votes=votes)


class Audit:
    def __init__(self, target, epoch):
        self.target, self.epoch = target, epoch
        self.batch_times = defaultdict(lambda: defaultdict(dict))
        self.pull, self.selection, self.emission = {}, {}, {}
        self.by_block = defaultdict(list)
        self.credits = defaultdict(dict)

    def observe(self, member, event):
        kind, at = event["event"], event["at_us"] - self.epoch
        if kind in ("batch_stored", "batch_received", "batch_queued", "batch_broadcast",
                    "availability_quorum", "proof_queued"):
            times = self.batch_times[batch_key(event["batch"])][kind]
            times[member] = min(at, times.get(member, at))
        elif kind in ("proposal_pull_started", "proposal_payload_selected", "proposal_emitted"):
            book = {"proposal_pull_started": self.pull, "proposal_payload_selected": self.selection,
                    "proposal_emitted": self.emission}[kind]
            r = event["round"]
            if member != r % len(MEMBERS) or r in book:
                raise ValueError("ambiguous leader or duplicate selection")
            book[r] = (at, event)
        elif kind in VOTES or kind == "committed":
            self.by_block[block_key(event)].append((at, member, event))

    def output(self, directory, member, relevant):
        if not relevant:
            return
        for item in journal(directory / "output.jsonl"):
            for batch in item["batches"]:
                key = batch_key(batch["key"])
                if key not in relevant:
                    continue
                for tx in batch["transactions"]:
                    if not tx["own_credit"]:
                        continue
                    if (member != tx["origin"] or not tx["first_seen"] or not tx["eligible"]
                            or tx["request_id"] in self.credits[key]):
                        raise ValueError("invalid origin credit")
                    self.credits[key][tx["request_id"]] = dict(
                        origin=member, materialized_us=item["append_us"] - self.epoch,
                        block=block_key(item["block"]), section=section_key(item["section"]))

    def candidates(self):
        result = {}
        for digest in self.target["digests"]:
            matches = [key for key, times in self.batch_times.items()
                       if key[-1] == digest and self.target["sender"] in times["batch_broadcast"]]
            if len(matches) != 1:
                raise ValueError("ambiguous target broadcast identity")
            key = matches[0]
            result[key] = []
            for r, (at, selection) in sorted(self.selection.items()):
                if any(b["digest"] == digest for b in selection["batches"]):
                    positions = sections(selection)
                    if key not in positions:
                        continue
                    if r in self.emission:
                        emitted, event = self.emission[r]
                        if at > emitted:
                            raise ValueError("selection follows emission")
                        result[key].append((block_key(event), positions))
        return result

    def item(self, key, blocks, intended):
        sender = self.target["sender"]
        observations = self.batch_times[key]
        broadcast = observations["batch_broadcast"][sender]
        next_pull = None
        if intended is not None:
            for r, (at, pull) in sorted(self.pull.items()):
                if at >= broadcast and r % len(MEMBERS) == intended:
                    next_pull = dict(round=r, at_us=at, excluded=sender in pull["excluded_authors"],
                                     minimum_batch_age_us=pull["minimum_batch_age_us"],
                                     emitted=r in self.emission,
                                     carried=any(block[0] == r for block, _ in blocks))
                    break

        appearances = []
        for block, positions in blocks:
            r, digest = block
            index = positions[key]
            evidence = prefix_evidence(self.by_block[block], index)
            first = evidence["first_commit"]
            # A supporting vote strictly before the sender's fixed deadline cannot
            # be explained by that delayed copy. The trace cannot identify the RPC.
            before_hold = set()
            boundary_wait = set()
            if index >= 0:
                for at, voter, _, prefix in evidence["votes"]["qc_vote_sent"]:
                    hold = self.target["delay_us"].get(voter)
                    if hold and at < self.target["publication_us"] + hold:
                        if prefix > index:
                            before_hold.add(voter)
                        elif prefix == index:
                            boundary_wait.add(voter)
            suffix = []
            if first and index >= first["to_prefix"]:
                for k, pos in positions.items():
                    if pos < index or k[1] == key[1]:
                        continue
                    times = self.batch_times[k]
                    stored = min(times["batch_stored"].values(), default=None)
                    credits = self.credits[k]
                    suffix.append(dict(batch=k, subblock=pos, stored_us=stored,
                                       received_us=times["batch_received"], queued_us=times["batch_queued"],
                                       credits=credits))
            deferred = {request for row in suffix for request, tx in row["credits"].items()
                        if row["stored_us"] is not None and row["stored_us"] <= first["at_us"]
                        and tx["origin"] != sender and tx["materialized_us"] > first["at_us"]}
            appearances.append(dict(round=r, digest=digest, leader=r % len(MEMBERS),
                                    selected_us=self.selection[r][0], emitted_us=self.emission[r][0],
                                    subblock=index, other_suffix_batches=suffix,
                                    supporters_before_hold_deadline=sorted(before_hold),
                                    votes_at_boundary_before_hold_deadline=sorted(boundary_wait),
                                    below_storage_at_first_commit=(
                                        evidence["supporters_by_first_commit"] < STORAGE
                                        if first and index >= 0 else None),
                                    other_origin_stored_then_materialized=len(deferred), **evidence))
        appearances.sort(key=lambda item: item["emitted_us"])
        return dict(batch=key, batch_observations_us=dict(observations), intended_first_pull=next_pull,
                    appearances=appearances, credits=self.credits[key],
                    first_outcome=appearances[0]["outcome"] if appearances else "not_proposed",
                    later_proof_selection=any(a["subblock"] == -1 for a in appearances[1:]))


def analyze(directory, leader=None):
    root = Path(directory).resolve()
    summary = native.bounded_json(root / "summary.json", limit=64 * 1024**2)
    config = native.bounded_json(root / "config.json")
    digest = native.sha256(root / "config.json")
    auth = summary.get("authentication", {})
    if (summary["status"] != "passed" or auth.get("verified") is not True
            or auth.get("verification_scope") != "signed-receipts-and-file-digests-only"
            or auth.get("index_sha256") != native.sha256(root / "archive-index.json")
            or summary["configuration_sha256"] != digest
            or config["deployment_profile"] != "loopback-figure4-n20-v1"
            or len(config["addresses"]) != len(MEMBERS) or not config.get("latency_trace")
            or config.get("batch_policy", "native") != "native"):
        raise ValueError("requires a passed native, traced 20-member local Raptr trial")
    verified = authentication_map(auth, MEMBERS)
    leader, target = read_trial(root / "omission", summary["omissions"], leader)
    if (summary.get("target_leader", leader) != leader or
            summary.get("delay_ms", 0) * 1000 != summary["omissions"]["delay_us"]):
        raise ValueError("summary and target schedule disagree")
    epoch = summary["epoch_us"]
    audit = Audit(target, epoch)
    replicas = root / "replicas"
    files = bound_files(config, MEMBERS, replica_directory=replicas)
    for member in MEMBERS:
        folder = replicas / f"node-{member}"
        receipt = folder / "final.json"
        signed = native.bounded_json(receipt)
        body = signed["body"]
        if (verified[str(member)]["receipt_sha256"] != files[str(receipt)]["sha256"]
                or signed["signer"] != member or body["id"] != member or body["epoch_us"] != epoch
                or body["configuration_sha256"] != digest or body["run_id"] != config["run_id"]
                or body["status"] != "completed" or body.get("error") is not None):
            raise ValueError("receipt verification or run identity mismatch")
        path = folder / "latency-trace.json"
        with raptr_trace.read(path, config, digest, member, files[str(path)]) as trace:
            for event in trace["events"]:
                audit.observe(member, event)
    groups = audit.candidates() if target else {}
    relevant = set(groups)
    for appearances in groups.values():
        for _, positions in appearances:
            relevant.update(positions)
    for member in MEMBERS:
        audit.output(replicas / f"node-{member}", member, relevant)
    items = [audit.item(k, blocks, leader) for k, blocks in groups.items()]
    return dict(schema="raptr-publication-audit-v1", run_id=config["run_id"], epoch_us=epoch,
                configuration_sha256=digest, summary_sha256=native.sha256(root / "summary.json"),
                storage_threshold=STORAGE, intended_leader=leader, target=target, batches=items,
                publication_status="observed" if target else "no_target_observed",
                first_outcomes=dict(Counter(i["first_outcome"] for i in items)),
                later_proof_selections=sum(i["later_proof_selection"] for i in items),
                vote_columns=["at_us", "observer", "voter", "prefix"],
                interpretation=[
                    "supporters_by_first_* counts globally sent QC votes. local_qc_at_cc_vote "
                    "counts distinct observed QC senders using the highest received prefix "
                    "at each local CC vote. The vote can also use a forwarded QC. This is not "
                    "an independent signature check or a reconstruction of certificate membership.",
                    "Times relative to the common monotonic epoch. Subblock -1 denotes a proof.",
                    "The first commit is the earliest initial committed event across replicas.",
                    "Prefix votes count distinct senders, including revisions up to the named cutoff.",
                    "Commit traces may include indirect commits. No independent QC or CC verification.",
                    "Truncation at a subblock does not establish which missing batch caused it.",
                    "Suffix counts require observed origin storage and eventual unique origin credit.",
                    "Network receipt precedes storage. Supporting votes before a hold expires "
                    "indicate alternate availability, but do not identify a repair RPC.",
                ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--leader", type=int, choices=MEMBERS,
                        help="optional check against the scheduled intended leader")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = analyze(args.run, args.leader)
    native.atomic_json(args.output, result)
    print(json.dumps({k: result[k] for k in
                      ("publication_status", "first_outcomes", "later_proof_selections")}))


if __name__ == "__main__":
    main()
