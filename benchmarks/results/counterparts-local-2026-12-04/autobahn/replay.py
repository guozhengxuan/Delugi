"""Check saved Autobahn journals, retained bytes and native signatures without starting replicas."""
import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def read(path):
    return json.loads(path.read_bytes())


def records(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def pause_evidence(root, manifest, ledgers):
    start, end = [manifest["pause_signals"][field] for field in ("paused_us", "resumed_us")]
    requests = [row for ledger in ledgers for row in ledger["requests"]]
    by_replica = [{r["request_id"]: r["materialized_us"] for r in ledger["outputs"]} for ledger in ledgers]
    during = [r for r in requests if r.get("admitted_us") is not None and start <= r["admitted_us"] < end]
    after = [r for r in requests if r["scheduled_us"] >= end]

    def completed_later(cohort):
        return sum(all(results.get(r["request_id"], -1) >= end for results in by_replica) for r in cohort)

    return {"interval_us":[start,end], "during_admissions":len(during),
            "during_admissions_completed_everywhere_after_resume":completed_later(during),
            "scheduled_after_resume":len(after),"later_arrivals_completed_everywhere":completed_later(after)}


def verify_fault_witnesses(root, binary, profile, dataset, manifest):
    sys.dont_write_bytecode=True
    sys.path.insert(0,str(HERE.parents[3]/"scripts/baselines"))
    from autobahn_fault_evidence import summarize

    # Native per-slot public-key rank is (slot+view) mod 4. Replica 1 is the
    # designated first leader in these six pinned test configurations.
    authority_names=read(root/"committee.json")["authorities"]
    name=sorted(authority_names,key=base64.b64decode)[2]
    with tempfile.TemporaryDirectory() as tmp:
        projection=Path(tmp)
        (projection/"keys").mkdir()
        (projection/"keys/key-1.json").write_text(json.dumps({"name":name}))
        correct=manifest["settings"]["correct_replicas"]
        filenames=["committee.json"]
        for i in correct:
            filenames.extend([f"primary-{i}.log",f"ledger-{i}.json",f"observer-{i}"])
        for filename in filenames:
            (projection/filename).symlink_to(root/filename,target_is_directory=(root/filename).is_dir())
        verified=summarize(projection,binary.with_name(profile+"-verifier"),profile,correct,1,manifest["pause_signals"])
    if dataset=="candidate":
        expected=read(HERE/(profile+"-pause-first-leader.json"))
    else:
        expected=read(HERE/"staged-fault-checks.json")["recovery"][profile+"-pause"]
    require(verified==expected,"signed fault-time or post-resume witnesses differ")


def check_stall(root, correct):
    result = {}
    for replica in correct:
        observer = root / f"observer-{replica}"
        slots = [row for row in records(observer/"primary/slots.jsonl") if row["event"]=="header"]
        available = {row["digest"] for row in records(observer/"worker-0/available.jsonl")}
        log = (root / f"primary-{replica}.log").read_text()
        timeouts = re.findall(r"Timeout reached for slot 5, view (\d+)", log)
        created = [line.split()[0][1:] for line in log.splitlines() if "Created B" in line]
        committed = [line.split()[0][1:] for line in log.splitlines() if "Committed B" in line]
        ledger = read(root/f"ledger-{replica}.json")
        result[str(replica)] = {"slot5_wakeups":[int(n) for n in timeouts],
            "native_enqueued":ledger["native_enqueued_count"],"worker_distinct_batch_digests":len(available),
            "worker_batch_set_sha256":hashlib.sha256("\n".join(sorted(available)).encode()).hexdigest(),
            "headers_by_slot":dict(sorted(Counter(str(row["slot"]) for row in slots).items())),
            "ordered_batch_references":sum(len(row["batches"]) for row in slots),
            "payload_blocked_headers":ledger["payload_blocked_headers"],
            "first_payload_digest_utc":created[0],"last_header_commit_utc":committed[-1]}
    return result


def trial(root, binary, dataset):
    manifest = read(root/"manifest.json")
    archived = read(root/"verified-native-output.json")
    settings = manifest["settings"]
    correct = settings["correct_replicas"]
    profile = manifest["baseline"]
    require(archived == manifest["native_output_evidence"], f"{root}: conflicting verifier receipts")
    if binary:
        config = read(root/"primary-config.json")
        config["directory"] = str(root.resolve())
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp)/"relocated.json"
            local.write_text(json.dumps(config))
            cmd=[str(binary), "--protocol",profile,"--config",str(local),"--verify-workload-archive",str(root/"typed-archive.json")]
            actual = json.loads(subprocess.check_output(cmd))
            require(actual == archived, f"{root}: signed archive replay differs")
    ledgers = [read(root/f"ledger-{i}.json") for i in correct]
    first = archived["replicas"][0]
    receipt = manifest["finite_output_receipt"]
    result = {"native_pin":manifest["source_commit"],"manifest_sha256":digest(root/"manifest.json"),
            "native_output_sha256":digest(root/"verified-native-output.json"),
            "correct":correct,"planned":receipt["planned"],"admitted":receipt["admitted"],
            "delivered_at_all_correct":receipt["all_correct_completed"],"batch_prefix":archived["common_batch_prefix"],
            "request_prefix":manifest["agreement"]["common_prefix_length"],
            "first_slot_view":first["first_slot"]["view"],"first_slot_phase":first["first_slot"]["phase"],
            "per_replica":{str(r["id"]):{k:r[k] for k in ("fast_slots","slow_slots","materialized_headers","transactions","output_sha256")} for r in archived["replicas"]}}
    require(archived["native_qc_binds_lane_tip_map"] is False, "unexpected native proof scope")
    if manifest.get("pause_signals"):
        result["pause"] = pause_evidence(root, manifest, ledgers)
        if binary:
            verify_fault_witnesses(root,binary,profile,dataset,manifest)
    if profile=="autobahn" and settings.get("silent_first_leader"):
        result["stall"] = check_stall(root, correct)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dataset",choices=["candidate","staged"])
    cli.add_argument("trials",type=Path,help="candidate-runs directory or extracted staged archive")
    cli.add_argument("--bundles",type=Path,help="directory containing each profile's native verifier/CLI bundle")
    cli.add_argument("--print-summary",action="store_true",help="print computed data without comparison to the frozen result")
    args=cli.parse_args()
    trials=args.trials.resolve()
    result={}
    for profile in ("autobahn","autobahn-blips"):
        for scenario in ("healthy","silent","pause"):
            case=f"{profile}-{scenario}"
            if args.dataset=="candidate":
                dirname=case if scenario=="healthy" else case+"-first-leader"
                root=trials/dirname/"trial"
            else:
                root=trials/case
            binary = (args.bundles/profile/"autobahn-node").resolve() if args.bundles else None
            result[case]=trial(root,binary,args.dataset)
    if args.print_summary:
        print(json.dumps(result,indent=2))
    else:
        expected = read(Path(__file__).with_name(args.dataset+".json"))
        require(result == expected,"saved trial reduction differs from the frozen result")
        print(f"{args.dataset}: six archived trials match; native signature replay " + ("verified" if args.bundles else "not requested"))


if __name__=="__main__":
    main()
