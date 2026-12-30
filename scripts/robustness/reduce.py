"""Reduce local, verified publication trials into portable figure data.

Each positional argument is a passed Figure 4 publication-v2 run directory.
The runner authenticates the native results. Repeat the publication schedule,
origin journal and denominator checks here. Never copy keys into the export.
"""
import argparse
import csv
import gzip
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

US = 1_000_000
KINDS = {"BATCH": "Delugi", "QS_BATCH": "Raptr", "OWN_BLOCK": "Mysticeti-C"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_csv(path, entries):
    with path.open("w", newline="") as stream:
        w = csv.DictWriter(stream, fieldnames=list(entries[0]))
        w.writeheader()
        w.writerows(entries)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_receipt(folder, meta):
    path = folder.with_name(folder.name + ".run.json")
    if not path.is_file():
        return meta.get("binary_sha256")
    receipt = json.loads(path.read_bytes())
    for file, key in (("summary.json", "summary_sha256"), ("origins.csv.gz", "origin_sha256"),
                      ("omission/schedule.txt", "schedule_sha256"), ("proxy.json", "proxy_sha256")):
        require(sha(folder/file) == receipt[key], f"changed {folder.name}/{file}")
    ledgers = {p.name:sha(p) for p in (folder/"omission").glob("*.csv")}
    require(ledgers == receipt["ledgers"], "changed publication ledger")
    binary = receipt.get("binary_sha256", meta.get("binary_sha256"))
    require(binary == meta.get("binary_sha256", binary), "binary mismatch")
    return binary


def cohort(rows, origin, start, end, bin_us):
    """Bin outputs by completion, latencies by admission. Retain the denominator."""
    count = math.ceil((end-start)/bin_us)
    samples = [[] for _ in range(count)]
    admitted, finished = Counter(), Counter()
    for who, a, b in rows:
        if who == origin:
            continue
        if b is not None and start <= b < end:
            finished[(b-start)//bin_us] += 1
        if a is not None and start <= a < end:
            group = (a-start)//bin_us
            admitted[group] += 1
            if b is not None:
                samples[group].append((b-a)/1000)
    for i, values in enumerate(samples):
        values.sort()
        lo = start+i*bin_us
        hi = min(end, lo+bin_us)
        incomplete = admitted[i]-len(values)
        rank = math.ceil(admitted[i]/2)
        yield dict(start_s=lo/US, end_s=hi/US,
                   output_tps=finished[i]*US/(hi-lo), outputs=finished[i],
                   admitted=admitted[i], completed=len(values), unfinished=incomplete,
                   p50_ms=values[(len(values)-1)//2] if values else None,
                   p95_ms=values[math.ceil(len(values)*.95)-1] if values else None,
                   p50_low_ms=(values[rank-1-incomplete] if rank > incomplete else 0) if rank else None,
                   p50_high_ms=values[rank-1] if rank and rank <= len(values) else None)


def load_trial(folder):
    from figure4_loss import verify
    raw = (folder / "summary.json").read_bytes()
    meta = json.loads(raw)
    require(meta["status"] == "passed" and meta["publications"], f"trial failed {folder}")
    binary = check_receipt(folder, meta)
    loss = json.loads(json.dumps(verify(folder / "omission")))
    require(meta["omissions"] == loss and loss["profile"] == "publication-v2", "ledger mismatch")
    name = KINDS[loss["publication_kind"]]
    n = len(loss["by_sender"])
    start, end = loss["fault_at_us"], loss["fault_end_us"]
    duration = int(meta["duration_s"]*US)
    require(n == 20 and meta["encoded_transaction_bytes"] == 310, "incorrect deployment profile")
    require(start == meta["fault_at_s"]*US and end == meta["fault_end_s"]*US and end < duration,
            "impaired interval or missing restored load")
    scenario = "loss" if meta["loss"] else ("delay" if loss["delay_us"] else "control")
    if scenario == "loss":
        require(loss["dropped"] > 0 and loss["released"] == 0, "no original copy lost")
    elif scenario == "delay":
        require(loss["dropped"] == 0 and loss["released"] == n-2, "incomplete deferred fanout")
    else:
        require(loss["dropped"] == loss["released"] == 0, "impaired control")
    archive = folder / "origins.csv.gz"
    with archive.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == meta["origins_sha256"],
                "origin archive changed")
    rows = []
    limit = duration + int(meta["drain_s"]*US)
    counts = Counter()
    with gzip.open(archive,"rt",newline="") as stream:
        reader = csv.reader(stream)
        require(next(reader)==["origin","admitted_us","materialized_us"],"unexpected journal")
        for origin, admitted, materialized in reader:
            a = int(admitted) if admitted else None
            b = int(materialized) if materialized else None
            require((a is None or a >= 0) and (b is None or a is not None and b >= a),
                    "invalid elapsed time")
            counts[int(origin)] += 1
            rows.append((int(origin), a, b if b is not None and b < limit else None))
    require(counts == {i: int(meta["rate"]*duration//(US*n)) for i in range(n)}, "missing origin rows")
    require(int(meta.get("delay_ms", 0))*1000 == loss["delay_us"], "schedule disagrees with delay")
    require(int(meta.get("target_leader",loss["early_peer"])) == loss["early_peer"], "wrong early peer")
    info = dict(trial=folder.name,protocol=name,case=scenario,n=n,rate=meta["rate"],
                duration_s=duration/US,drain_s=meta["drain_s"],start_s=start/US,stop_s=end/US,
                delay_ms=loss["delay_us"]/1000,source=meta["sender"],eligible=loss["source"],
                total_publications=loss["during"],omitted=loss["dropped"],released=loss["released"],
                early_peer=loss["early_peer"],seed=meta["seed"],bytes=meta["encoded_transaction_bytes"],useful_bytes=meta["useful_bytes"],
                trace=bool(meta.get("trace")),proxy_workers=meta.get("proxy_workers"),
                ordering_batch=meta.get("ordering_batch"),batch_ms=meta.get("batch_ms"),
                egress_mbps=meta.get("egress_mbps"),binary_sha256=binary,
                release_slack_us=loss["max_release_lag_us"],
                planned=len(rows),admitted=sum(a is not None for _,a,_ in rows),
                complete=sum(b is not None for _,_,b in rows),target_us=loss.get("target_us"),
                topology=hashlib.sha256(json.dumps(meta["one_way_ms"]).encode()).hexdigest(),
                journal_sha256=meta["origins_sha256"],summary_sha256=hashlib.sha256(raw).hexdigest())
    return info, rows


def pair_key(trial):
    return tuple(trial[k] for k in ("protocol","rate","source","topology","useful_bytes",
                 "duration_s","start_s","stop_s","drain_s","seed","early_peer","trace",
                 "proxy_workers","ordering_batch","batch_ms","egress_mbps","binary_sha256"))


def output_gaps(folder, trial, tx):
    """Relate each recipient's omissions to its largest interval between outputs."""
    dropped = Counter()
    with (folder/"omission"/f"replica-{trial['source']}.csv").open() as f:
        for row in csv.DictReader(f):
            dropped[int(row["peer"])] += int(row["omitted"])
    require(sum(dropped.values()) == trial["omitted"], "unexpected sender")
    for who in range(trial["n"]):
        times = sorted(b for member,_,b in tx if member==who and b is not None)
        gap,start,end = max(((b-a,a,b) for a,b in zip(times,times[1:])), default=(None,)*3)
        yield dict(trial=trial["trial"],origin=who,dropped_to_origin=dropped[who],
                   completed=len(times),largest_gap_us=gap,start_us=start,end_us=end,
                   origins_sha256=trial["journal_sha256"])


def reduce_trials(folders, output, bin_s, event_ms):
    trials, windows, events, phases, source, gaps = [], [], [], [], [], []
    seen = set()
    loaded = [load_trial(folder) for folder in folders]
    durations = {pair_key(m): m["delay_ms"] for m,_ in loaded if m["case"] == "delay"}
    for folder, (info, tx) in zip(folders, loaded, strict=True):
        require(info["trial"] not in seen, "duplicate trial name")
        seen.add(info["trial"])
        trials.append(info)
        key = {name: info[name] for name in ("trial","case","protocol")}
        duration = round(info["duration_s"]*US)
        start, end = (round(info[k]*US) for k in ("start_s","stop_s"))
        hold = durations.get(pair_key(info))
        info["experiment"] = "delay" if hold else "loss"
        if hold:
            require(info["case"] != "loss","delay and loss cases share a control")
            start = info["target_us"]
            end = start + round(hold*1000)
            require(0 < start < end < duration, "invalid hold span")
        else:
            gaps.extend(output_gaps(folder,info,tx))
        for r in cohort(tx,None,0,duration,round(bin_s*US)):
            windows.append({**key, **r})
        for phase,a,b in [("before",0,start),("during",start,end),("after",end,duration)]:
            r = next(cohort(tx, info["source"] if hold else None, a, b, b-a))
            phases.append({**key,"phase":phase,"origins":"others" if hold else "all",**r})
        if hold:
            trigger = info["target_us"]
            step = round(event_ms*1000)
            # Align every run to its target publication, including the healthy pair.
            lo = trigger - min(2*US//step,trigger//step)*step
            hi = trigger + min(math.ceil((hold*1000+2*US)/step),(duration-trigger)//step)*step
            for who,a,b in tx:
                if who == info["source"] and a is not None and lo <= a < hi:
                    source.append({**key,"admission_s":(a-trigger)/US,
                                   "latency_ms":(b-a)/1000 if b is not None else None})
            for r in cohort(tx,info["source"],lo,hi,step):
                for k in ("start_s","end_s"):
                    r[k] = round(r[k]-trigger/US,6)
                events.append({**key, **r})
    output.mkdir(parents=True,exist_ok=True)
    for name, data in (("trials",trials),("windows",windows),("events",events),
                       ("phases",phases),("source",source),("origin_gaps",gaps)):
        if data:
            write_csv(output/f"{name}.csv", data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs",nargs="+",type=Path)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--bin-s",type=float,default=5)
    parser.add_argument("--event-ms",type=int,default=500)
    args = parser.parse_args()
    require(args.bin_s > 0 and args.event_ms > 0,"positive widths required")
    reduce_trials(args.runs,args.out,args.bin_s,args.event_ms)
