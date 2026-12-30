"""First rotation of the native WAN silent-first-leader controls.

The fault is a static, startup omission. Summarize exactly slots 1–3, including
empty proposals. A later successful slot never replaces a missing successor.
All times are differences measured by a single process.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
from pathlib import Path
import runpy


CASES = ("healthy", "silent-first-leader")
STARTS = {"delugi": "admission of round 1, possibly before workload start",
          "commit-moonshot": "native local arm epoch",
          "simpleit-mempool": "native local arm epoch"}
ENDPOINTS = {
    "delugi": "Leader outbox, direct CER commitment, ordered descriptor release. Batches may follow.",
    "commit-moonshot": "Leader proposal and commit when recorded, signed ordered block observation at each replica.",
    "simpleit-mempool": "Local cut acceptance when recorded, DECIDE-backed application of the ordered cut path. Payloads may follow.",
}


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _row(mapping, i):
    # Python controller dictionaries become string keyed at JSON checkpoints.
    return mapping[i] if i in mapping else mapping[str(i)]


def _sha(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(data)
        return h.hexdigest()


def _elapsed(t, start):
    _check(type(t) is int and type(start) is int and 0 <= start <= t, "invalid local ordering clock")
    return t - start


def _arm(resolved):
    p, e, n, case = (resolved[k] for k in ("protocol", "effective", "nodes", "case"))
    _check(e.get("silent_window") is True and case in CASES and p in STARTS,
           "not a WAN silent-window arm")
    silent = (1 if p == "simpleit-mempool" else 0) if case == CASES[1] else None
    correct = [i for i in range(n) if i != silent]
    _check(e["faulty_identities"] == ([] if silent is None else [silent])
           and resolved["allocation"]["honest_origins"] == correct
           and not e["duration"]["warmup_s"] and e["duration"]["drain_s"] > 5,
           "wrong silent identity, origin set or evidence collection policy")
    timing = e["timing"]
    if p == "delugi":
        _check(e["ordering_mode"] == "recovery" and e["history_lag"] == 3 and e["causal_trace"],
               "Delugi requires traced recovery with lag 3")
    elif p == "commit-moonshot":
        _check(e.get("dissemination", "local") == "local" and timing["view_timeout_multiplier"] == 3,
               "expected standard inline Commit Moonshot")
    else:
        _check(timing["round_timeout_multiplier"] == 8, "expected Opt-Mempool-Simple-IT at 8 Delta")
    return p, n, silent, correct, timing["Delta_ms"]


def plans(config, nodes, rate):
    """Resolve and validate six real process arms without executing them."""
    from campaign_adapters import resolve
    arms = [resolve(config, p, nodes, rate, case) for p in STARTS for case in CASES]
    for arm in arms:
        _arm(arm)
    return arms


def observe_opening(events, n, report):
    """Tap a frozen trace once, including empty slots before load injection."""
    from cohort_metrics import identity
    kinds = {"admission", "direct_commit", "prefix_release", "no_cer", "no_vote_skip", "recovery_trigger"}
    marks = {}
    report["next_rotation_at_us"] = None
    for event in events:
        r, kind, at = event["round"], event["event"], event["at_us"]
        if kind == "run_context":
            detail = event["detail"]
            report.update(mode=detail["ordering_mode"], silent=detail["silent"], bound_ms=detail["bound_ms"])
        elif kind == "admission" and r == n + 1:
            report["next_rotation_at_us"] = at
        elif 1 <= r <= 3 and (kind in kinds or
                (kind == "ordering_outbox" and event["detail"]["kind"] == "PROPOSE")):
            mark = dict(round=r, event=kind, at_us=at)
            if kind in ("ordering_outbox", "direct_commit", "prefix_release"):
                mark["digest"] = identity(event["detail"]["digest"])
            if kind == "ordering_outbox":
                mark["signer"] = event["detail"]["signer"]
            if kind == "recovery_trigger":
                mark["reason"] = event["detail"]["reason"]
            marks.setdefault((r, kind), mark)
        yield event
    report["events"] = list(marks.values())


def _delugi(result, root, n, silent, correct, delta):
    fault = result["fault"]
    _check(result["status"] == "passed" and result["protocol_bound_ms"] == delta
           and result["ordering_options"]["ordering_mode"] == "recovery"
           and fault["correct_origins"] == correct and fault["replica"] == silent
           and fault["kind"] == ("none" if silent is None else "native_protocol_silence_from_first_round"),
           "Delugi native fault or timing differs")
    if silent is not None:
        _check(_row(result["agreement"]["executed_counts"], silent) == 0
               and all(_row(fault["honest_last_delivered"], i) >= 4 for i in correct),
               "Delugi silent origin or honest prefix progress differs")
    stages = result["origin_stages"]
    _check(sorted(r["replica"] for r in stages) == correct, "incomplete Delugi opening trace population")
    fields = {"ordering_outbox": "proposal_us", "direct_commit": "commit_us", "prefix_release": "ordered_us",
              "admission": "admission_us", "no_cer": "no_cer_us", "no_vote_skip": "strict_skip_us",
              "recovery_trigger": "trigger_us"}
    for report in sorted(stages, key=lambda x: x["replica"]):
        i, opening = report["replica"], report["opening_ordering"]
        _check(report["protocol"] == "delugi" and report["run_id"] == result["stage_run_id"]
               and opening["bound_ms"] == delta and opening["mode"] == "recovery" and opening["silent"] == silent,
               "Delugi trace binding differs")
        events = opening["events"]
        starts = [m["at_us"] for m in events if m["round"] == 1 and m["event"] == "admission"]
        _check(len(starts) == 1, "missing or duplicate Delugi first admission")
        start = starts[0]
        rotation = opening["next_rotation_at_us"]
        slots = {r: {} for r in (1, 2, 3)}
        for mark in events:
            r, kind, t = mark["round"], mark["event"], mark["at_us"]
            _check(r in slots and kind in fields and fields[kind] not in slots[r], "invalid Delugi opening mark")
            row = slots[r]
            elapsed = _elapsed(t, start)
            if kind == "ordering_outbox":
                _check(i == mark["signer"] == r - 1, "wrong Delugi proposer")
            if kind in ("ordering_outbox", "direct_commit", "prefix_release"):
                _check(row.setdefault("digest", mark["digest"]) == mark["digest"], "Delugi digest mismatch")
            if kind == "recovery_trigger":
                row["trigger"] = mark["reason"]
            row[fields[kind]] = elapsed
        _check(all("admission_us" in row for row in slots.values()), "incomplete Delugi admission trace")
        yield i, slots, dict(load_start_us=opening["load_start_us"] - start,
                             next_rotation_us=None if rotation is None else _elapsed(rotation, start))


def _moonshot(result, root, n, silent, correct, delta):
    controls = result["controls"]
    _check(result["status"] == "completed" and controls["nodes"] == n and controls["delta_ms"] == delta
           and controls["view_timeout_multiplier"] == 3 and controls.get("dissemination", "local") == "local"
           and controls["case"] == CASES[silent is not None] and controls["quorum"] == n - (n - 1) // 3
           and controls["withheld_leader"] == silent and controls["active"] == correct
           and result["correct_replicas"] == result["agreement"]["verified_observers"] == correct,
           "Moonshot controls or observer population differ")
    if silent is not None:
        _check(_row(result["cleanup"], silent) == {"state": "not_started", "key_removed": True},
               "Moonshot leader was not withheld")
    receipts = {str(i): _row(result["collection"], i)["observer"] for i in correct}
    # Recheck the native-verified TC against the retained archive, including on resume.
    from run_moonshot_local import check_native_proof_counts
    witnesses = check_native_proof_counts(root, result["run_id"], controls, receipts)
    _check(witnesses == result["view_one_timeout_observers"] and (silent is None or witnesses),
           "Moonshot first-view TC evidence differs")
    for i in correct:
        for tc in receipts[str(i)]["timeout_certificates"]:
            signers = set(tc["signers"])
            _check(len(tc["signers"]) == len(signers) >= controls["quorum"] and signers <= set(correct),
                   "Moonshot TC has wrong signers")
        arm = _row(result["arms"], i)["arm"]
        start = arm["epoch_us"]
        path = root / f"observer-{i}/output.jsonl"
        _check(arm["run_id"] == result["run_id"] and _sha(path) == receipts[str(i)]["output_sha256"],
               "Moonshot signed ledger or run changed")
        slots = {}
        with path.open("rb") as stream:
            for ordinal, line in enumerate(stream):
                block = json.loads(line)
                r = block["view"]
                _check(block["ordinal"] == ordinal and block["run_id"] == result["run_id"]
                       and type(r) is int and r > max(slots, default=0), "invalid Moonshot opening block")
                if r > 3 or block["observed_us"] > arm["freeze_us"]:
                    break
                row = slots[r] = dict(digest=block["block_id"], ordered_us=_elapsed(block["observed_us"], start))
                for key in ("proposal_us", "commit_us"):
                    if block.get(key) is not None:
                        row[key] = _elapsed(block[key], start)
                if "proposal_us" in row:
                    _check(i == r - 1, "Moonshot proposal timestamp from non-proposer")
        yield i, slots, dict(first_view_tc=i in witnesses)


@lru_cache(maxsize=1)
def _simple_verifier():
    # Reuse the benchmark's pinned native transcript semantics, including cut
    # digests, parent paths, quorum checks and skipped-round timeout evidence.
    return runpy.run_path(str(Path(__file__).resolve().parents[2] / "core/simple-it/evidence/verify.py"))


def _simpleit(result, root, n, silent, correct, delta):
    _check(result["status"] == "completed" and result["ordering_rbc"] == "opt-rbc"
           and result["native_output"]["exact_native_prefix_agreement"] is True,
           "unverified Simple-IT output")
    if silent is not None:
        stopped = _row(result["hosts"], silent)["result"]
        marks = (root / f"host-{silent}/host-events.jsonl").read_text().splitlines()
        _check(stopped["status"] == "completed" and stopped["silent_leader"] and stopped["cohort_excluded"]
               and any(m["event"] == "leader_stopped_before_arm" and m["replica"] == silent
                       and m["monotonic_ns"] < stopped["epoch_monotonic_ns"] for m in map(json.loads, marks)),
               "Simple-IT first leader was not stopped before arm")
    verify = _simple_verifier()
    for i in correct:
        host = _row(result["hosts"], i)["result"]
        proof = host["native_verification"]
        _check(host["replica"] == proof["id"] == i and host["status"] == "completed" and proof["verified"] is True,
               "wrong Simple-IT native verifier receipt")

        def checked(name):
            relative = "fixture/" + name
            path = root / f"host-{i}" / relative
            _check(_sha(path) == host["evidence_sha256"][relative], "Simple-IT signed archive changed")
            return path

        cfg = json.loads(checked(f"workload-{i}.json").read_bytes())
        run = json.loads(checked("remote-run.json").read_bytes())
        timer = run["timer_mapping"]
        receipt = json.loads(checked(f"observer-{i}/final.json").read_bytes())
        body = json.loads(bytes.fromhex(receipt["body_hex"]))
        decisions = checked(f"observer-{i}/decisions.jsonl")
        meta = body["decision_evidence"]
        start = body["epoch_us"]
        _check(len(cfg["members"]) == n and cfg["id"] == i and cfg["run_id"] == run["run_id"]
               and timer["Delta_ms"] == delta and timer["round_timeout_multiplier"] == 8
               and timer["native_round_timeout_ms"] == 8 * delta and run["case"] == CASES[silent is not None]
               and run["correct"] == correct and run["run_id"] == body["run_id"] == result["nonce"] * 2
               and start * 1000 == host["epoch_monotonic_ns"] and body == receipt["body"]
               and meta["file"]["sha256"] == host["evidence_sha256"][f"fixture/observer-{i}/decisions.jsonl"],
               "Simple-IT run, timing or journal binding differs")
        replay = verify["Replay"]("simpleit-mempool", cfg)
        slots = {}
        for event in verify["records"](decisions, cfg["journal_limit_bytes"]):
            replay.event(event)
            if silent is not None and event["event"] == "timeout":
                _check(not any(verify["public"](name) == replay.members[silent]
                               for name in event["certificate"]["timeouts"]), "silent member in Simple-IT TC")
            if event["event"] != "apply":
                continue
            anchor, at = event["round"], event["committed_us"]
            if anchor > n or at > body["deadline_us"]:
                break  # Never credit an anchor from the next rotation.
            _check(len(event["accepted_us"]) == len(event["cuts"]), "Simple-IT cut timing vector differs")
            for cut, accepted in zip(event["cuts"], event["accepted_us"]):
                r = cut["round"]
                if r > 3:
                    break
                row = slots[r] = dict(digest=verify["cut_digest"](cut).hex(), decide_anchor=anchor,
                                      commit_us=_elapsed(at, start), ordered_us=_elapsed(at, start))
                if accepted is not None:
                    row["accepted_us"] = _elapsed(accepted, start)
                    _check(accepted <= at, "Simple-IT acceptance after decision")
            if anchor >= 3:
                break
        _check(silent is None or 1 in replay.timeouts, "missing Simple-IT first-round TC")
        yield i, slots, dict(first_round_tc=1 in replay.timeouts)


def analyze(resolved, result, directory):
    """Read already verified synchronous artifacts. Return portable, replayable evidence."""
    p, n, silent, correct, delta = _arm(resolved)
    read = {"delugi": _delugi, "commit-moonshot": _moonshot, "simpleit-mempool": _simpleit}[p]
    groups = {r: [] for r in (1, 2, 3)}
    local = []
    for i, slots, notes in read(result, Path(directory), n, silent, correct, delta):
        local.append(dict(replica=i, **notes))
        previous = 0
        for r, group in groups.items():
            row = slots.get(r, {})
            _check(r != 1 or silent is None or "digest" not in row, "silent slot contains an actual proposal")
            if "commit_us" in row:
                _check(row.get("proposal_us", 0) <= row["commit_us"], "proposal after commitment")
                if "proposal_us" in row:
                    row["proposal_to_commit_us"] = row["commit_us"] - row["proposal_us"]
                if p != "delugi":
                    _check(row["commit_us"] <= row["ordered_us"], "native commitment after ordered observation")
                else:
                    row["pre_load_commit"] = row["commit_us"] < notes["load_start_us"]
                    if row.get("ordered_us", -1) >= row["commit_us"]:
                        row["commit_to_ordered_us"] = row["ordered_us"] - row["commit_us"]
            if "ordered_us" in row:
                _check(previous <= row["ordered_us"], "ordered clock regressed")
                previous = row["ordered_us"]
            rotation = notes.get("next_rotation_us")
            if rotation is not None and max(row.get("ordered_us", -1), row.get("commit_us", -1)) >= rotation:
                row["crossed_rotation"] = True
            group.append(dict(replica=i, **row))
    slots = []
    for r, rows in groups.items():
        digests = {row["digest"] for row in rows if "digest" in row}
        _check(len(digests) <= 1, "observers disagree on opening proposal")
        ordered = [row["ordered_us"] for row in rows if "ordered_us" in row and not row.get("crossed_rotation")]
        commits = [row["commit_us"] for row in rows if "commit_us" in row and not row.get("crossed_rotation")]
        slots.append(dict(slot=r, leader=(r if p == "simpleit-mempool" else r - 1), observers=rows,
                          commit_observations=len(commits), ordered_observations=len(ordered),
                          max_local_commit_us=max(commits) if len(commits) == len(correct) else None,
                          max_local_ordered_us=max(ordered) if len(ordered) == len(correct) else None))
    return dict(schema="wan-opening-ordering-v1", protocol=p, case=resolved["case"], nodes=n,
                delta_bound_ms=delta, silent_identity=silent, static_fault=silent is not None,
                scope="A configured startup omission persists throughout the run. Only slots 1, 2 and 3 are sampled. "
                      "A missing endpoint stays unobserved. Later rotations are not independent trials.",
                clock=STARTS[p], endpoints=ENDPOINTS[p], observer_context=local, slots=slots,
                comparison_eligible=False)
