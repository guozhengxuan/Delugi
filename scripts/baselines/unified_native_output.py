"""Offline gates for unified native artifacts, using the local runners' verifiers."""
import json
import os
from pathlib import Path
import shutil
import subprocess
from evidence_progress import replay_seconds
import tempfile
import time

import deployment_prepare as prep
import autobahn_threshold as threshold
import mysticeti_receipts
import mysticeti_wal
import native_cohort_store


def await_stopped(processes):
    """Wait for the Linux thread group stop before opening native evidence."""
    deadline = time.monotonic() + 5
    for process in processes:
        while True:
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("native process stop was not confirmed before verification")
            state = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            if state == "T":
                break
            time.sleep(.005)


def wait_mysticeti_start(root, processes):
    # Polling the control file occurs inside the generator. The supervisor's
    # release precedes its local epoch. Start a conservative drain timer only
    # when the generator has published its native epoch.
    path = root / "cohort.jsonl"
    deadline = time.monotonic() + 10
    while not path.is_file():
        if time.monotonic() >= deadline or any(p.poll() is not None for p in processes):
            raise RuntimeError("native Mysticeti generator did not publish a journal")
        time.sleep(.001)
    with path.open("rb") as stream:
        while time.monotonic() < deadline and all(p.poll() is None for p in processes):
            pos = stream.tell()
            line = stream.readline(native_cohort_store.MAX_JOURNAL_RECORD + 1)
            if len(line) > native_cohort_store.MAX_JOURNAL_RECORD:
                raise ValueError("oversized native journal record")
            if not line.endswith(b"\n"):
                stream.seek(pos)
                time.sleep(.001)
            elif json.loads(line).get("event") == "start":
                return time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    raise RuntimeError("native Mysticeti generator did not publish a start")


def freeze_mysticeti(root, processes):
    (root / "receipt-request").touch(exist_ok=False)
    deadline = time.monotonic() + 12
    while not (root / "observer/header.json").is_file():
        if time.monotonic() >= deadline or any(p.poll() is not None for p in processes):
            raise RuntimeError("native complete-block receipt export did not finish")
        time.sleep(.005)
    (root / "observer/drain.closed").touch(exist_ok=False)


def _receipt(root, replica, cfg):
    starts = (row for row in native_cohort_store.journal_rows(root / "cohort.jsonl")
              if row.get("event") == "start")
    start = next(starts, None)
    if start is None:
        raise ValueError("native receipt has no generator start")
    released = ((root / "observer/drain.release").is_file() and cfg.get("case") == "healthy"
                and cfg.get("drain") == 5 and cfg["correct"] == list(range(len(cfg["counts"])))
                and not cfg.get("faulty") and cfg.get("omit_replica") is None
                and cfg.get("pause_replica") is None)
    return mysticeti_receipts.load(root / "observer", replica, cfg["counts"], cfg["useful_bytes"],
                                    "full", start, population_profile=cfg.get("population_profile"),
                                    drain_released=released)


def verify_mysticeti(root, replica, cfg):
    receipt = _receipt(root, replica, cfg)
    genesis = root / "fixture/genesis"
    committee = root / "observer/committee.yaml"
    shutil.copyfile(genesis / "committee.yaml", committee)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        proof = mysticeti_wal.verify_receipt_prefix(genesis / f"storage-{replica}/wal",
            mysticeti_wal.committee_keys(committee), receipt, Path(directory) / "index.sqlite",
            journal=root / "cohort.jsonl")
    mysticeti_receipts.bind_wal_fidelity({replica: receipt}, {replica: proof}, [replica])
    return {"committee_sha256": prep.sha(committee), "proof": proof,
            "journal_sha256": proof["full_journal_sha256"],
            "declared_observed_us": receipt["declared_observed_us"],
            "frozen_us": receipt["header"]["frozen_us"]}


def capture_threshold(root, replica):
    fixture = root / "fixture"
    observer = root / "observer"
    name = json.loads((fixture / f"key-{replica}.json").read_bytes())["name"]
    key_hash = threshold.public_hash(fixture)
    shutil.copyfile(fixture / threshold.PUBLIC, observer / threshold.PUBLIC)
    return threshold.metrics(observer, name, key_hash)


def verify_autobahn(root, replica, cfg, protocol, cli):
    # The integrated verifier expects local-run names. Refer only to this
    # validator's sealed output and public committee, never its signing key.
    committee = root / "observer/committee.json"
    shutil.copyfile(root / "fixture/committee.json", committee)
    journal_sha256 = prep.sha(root / "ledger.json")
    enabled = cfg.get("threshold_signatures", False)
    key_hash = threshold.public_hash(root / "observer") if enabled else None
    with tempfile.TemporaryDirectory(dir=root) as temporary:
        directory = Path(temporary)
        ledger = directory / f"ledger-{replica}.json"
        os.link(root / "ledger.json", ledger)
        os.link(committee, directory / "committee.json")
        if enabled:
            os.link(root / "observer" / threshold.PUBLIC, directory / threshold.PUBLIC)
        (directory / f"observer-{replica}").symlink_to(root / "observer", target_is_directory=True)
        config = directory / "config.json"
        prep.json_file(config, {"schema": "autobahn-roles-v1", "role": "primary", "profile": protocol,
            "directory": str(directory), "nodes": len(cfg["counts"]), "correct": cfg["correct"],
            "committee_sha256": prep.sha(committee)})
        checked = subprocess.run([cli, "--protocol", protocol, "--config", str(config),
                                  "--verify-workload-ledger", str(ledger)], check=True, timeout=replay_seconds(cfg),
                                 env=threshold.verifier_environment(directory, enabled),
                                 capture_output=True, text=True)
    proof = json.loads(checked.stdout)
    threshold.check_proof(proof, key_hash)
    if prep.sha(root / "ledger.json") != journal_sha256:
        raise ValueError("native Autobahn ledger changed during verification")
    if (proof.get("schema") != "autobahn-verified-output-v1" or proof.get("profile") != protocol
            or [row.get("id") for row in proof["replicas"]] != [replica]):
        raise ValueError("wrong Autobahn verifier or replica")
    threshold.check_fast_path(proof["replicas"], cfg.get("use_fast_path", True))
    threshold.check_slot_cuts(proof["replicas"], [replica])
    return {"committee_sha256": prep.sha(committee), "proof": proof, "journal_sha256": journal_sha256}


def autobahn_stages(native_output, replica, protocol, run_id):
    """Bind the local summary from the frozen, verified application ledger."""
    from stage_summary import merge
    proof = native_output["proof"]
    row, = proof["replicas"]
    if proof["profile"] != protocol or row["id"] != replica:
        raise ValueError("Autobahn timing source differs from verified origin")
    summary = row["origin_stages"]
    merge([summary], protocol, run_id, [replica])
    return summary


def reconcile_threshold(output, archives, proofs, result):
    configs = result["configuration_archives"]
    public = {row["threshold_public_sha256"] for row in configs.values()}
    if len(public) != 1:
        raise ValueError("native threshold public keys differ across validators")
    key_hash, = public
    observed = {}
    for i in archives:
        directory = output / f"host-{i}/observer"
        if threshold.public_hash(directory) != key_hash:
            raise ValueError("threshold public file changed in transit")
        counter = threshold.metrics(directory, configs[str(i)]["authority"], key_hash)
        if counter != result["hosts"][i]["result"]["threshold_metrics"]:
            raise ValueError("native threshold counters changed in transit")
        observed[i] = counter
    for proof in proofs.values():
        threshold.check_proof(proof, key_hash)
    verified = [proof["replicas"][0] for proof in proofs.values()]
    result.update(threshold_public_sha256=key_hash,
                  threshold_metrics=threshold.summarize(observed, verified, key_hash))


def reconcile(output, protocol, cfg, archives, result):
    """Bind the transferred journals, committee, verification and reduced rows."""
    correct = cfg["correct"]
    observed = {i: result["hosts"][i]["result"]["native_output"] for i in correct}
    if len({v["committee_sha256"] for v in observed.values()}) != 1:
        raise ValueError("native validators used different committees")
    receipts, proofs = {}, {}
    for i in correct:
        directory = output / f"host-{i}"
        ledger = archives[i].ledgers[i]
        row = observed[i]
        proofs[i] = row["proof"]
        committee, journal = (("committee.yaml", "cohort.jsonl") if protocol == "mysticeti"
                              else ("committee.json", "ledger.json"))
        if (prep.sha(directory / "observer" / committee) != row["committee_sha256"]
                or prep.sha(directory / journal) != row["journal_sha256"]
                or ledger["native_evidence"]["sha256"] != row["journal_sha256"]):
            raise ValueError("native evidence differs from the verified journal")
        if protocol == "mysticeti":
            receipts[i] = _receipt(directory, i, cfg)
            if (proofs[i]["full_journal_sha256"] != row["journal_sha256"]
                    or proofs[i]["reader_sha256"] != prep.sha(mysticeti_wal.__file__)):
                raise ValueError("native WAL verification source or journal differs")
            if receipts[i]["header"]["frozen_us"] != ledger["observed_us"]:
                raise ValueError("native observer cutoff differs from signed WAL verification")
        else:
            summary = proofs[i]["replicas"][0]
            if (summary["id"] != i or summary["transactions"] != ledger["native_receipt"]["output_count"]
                    or summary["output_sha256"] != ledger["native_receipt"]["output_sha256"]):
                raise ValueError("native Autobahn proof differs from streamed cohort")
    if protocol == "mysticeti":
        finite = mysticeti_receipts.summarize(receipts, correct)
        details = result["finite_output_receipt"]
        for key in ("planned", "admitted", "all_correct_completed"):
            if finite[key] != details[key]:
                raise ValueError("native Mysticeti membership differs from detailed cohort")
        def origins(receipt):
            return [(r["origin"], r["planned"], r["admitted"]) for r in receipt["origins"]]
        if origins(finite) != origins(details):
            raise ValueError("native Mysticeti per-origin admissions differ from detailed cohort")
        fidelity = mysticeti_receipts.bind_wal_fidelity(receipts, proofs, correct)
        finite["agreement"]["native_order_fidelity"] = fidelity
        result["agreement"]["native_order_fidelity"] = fidelity
        result["observer_finite_output_receipt"] = finite
    elif protocol.startswith("autobahn"):
        enabled = cfg.get("threshold_signatures", False)
        use_fast_path = cfg.get("use_fast_path", True)
        if enabled:
            reconcile_threshold(output, archives, proofs, result)
        else:
            for proof in proofs.values():
                threshold.check_proof(proof, None)
        verified = [proof["replicas"][0] for proof in proofs.values()]
        phases = result["threshold_metrics"]["phases"] if enabled else None
        threshold.check_fast_path(verified, use_fast_path, phases)
        result["native_cut_agreement"] = threshold.check_slot_cuts(verified, correct)
        result.update(signature_mode=threshold.mode(enabled), native_qc_binds_lane_tip_map=enabled,
                      qc_signer_identities_available=not enabled, use_fast_path=use_fast_path)
    result["native_output"] = observed
