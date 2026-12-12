#!/usr/bin/env python3
"""Reduce matched 20-validator omission runs. Plot output rate and cohort latency."""
import argparse
from collections import Counter
import csv
import gzip
import hashlib
import json
import math
from pathlib import Path

from figure4_loss import verify

NAMES = ("Delugi", "Raptr", "Mysticeti-C")
US = 1_000_000
WINDOW = 5
DURATION = 100
FAULT = 60
DRAIN = 21


def summarize(rows, start, end):
    """One vote per transaction at its origin. Never pool replica copies."""
    a0, a1 = start * US, end * US
    admitted = 0
    outputs = 0
    latency = []
    for admission, completion in rows:
        if completion is not None and a0 <= completion < a1:
            outputs += 1
        if admission is not None and a0 <= admission < a1:
            admitted += 1
            if completion is not None:
                latency.append((completion - admission) / 1000)
    latency.sort()
    lost = admitted - len(latency)
    # Nearest rank, same convention as the previous Mysticeti analysis.
    # Extreme placements of missing observations bracket the full cohort median.
    middle = math.ceil(admitted * .50) - 1
    return dict(start_s=start, end_s=end, outputs=outputs, output_tps=outputs / (end-start),
                admitted=admitted, completed=len(latency), unfinished=lost,
                **{f"p{p}_ms": latency[math.ceil(len(latency) * p / 100) - 1] if latency else None
                   for p in (50, 95, 99)},
                p50_lower_ms=(latency[middle-lost] if middle >= lost else 0) if admitted else None,
                p50_upper_ms=latency[middle] if 0 <= middle < len(latency) else None)


def link_stats(path):
    """Observed per-chunk loopback delays include serialization and queueing."""
    connections = json.loads(path.read_text())["connections"]
    data = {}
    for direction in ("client_to_replica", "replica_to_client"):
        n = sum(c[direction]["forwarded_chunks"] for c in connections)
        if n == 0:
            continue
        observed = sum(c[direction]["forward_delay_sum_us"] for c in connections)/1000/n
        target = sum(c["requested_delay_ms"][direction] * c[direction]["forwarded_chunks"]
                     for c in connections)/n
        data[direction] = dict(chunks=n, observed_ms=observed, configured_ms=target,
                               excess_ms=observed-target,
                               queue_capacity_waits=sum(c[direction]["queue_capacity_waits"]
                                                        for c in connections))
    return data


def read_run(path, name, reference):
    summary = json.loads((path / "summary.json").read_text())
    if summary["status"] != "passed":
        raise ValueError(f"failed {name} run")
    for key, value in reference.items():
        if summary[key] != value:
            raise ValueError(f"{name}: mismatched {key}")
    loss = summary["omissions"]
    audited = verify(path / "omission")
    if json.loads(json.dumps(audited)) != loss:
        raise ValueError(f"{name}: loss ledger differs from the run summary")
    if not (loss["source"] <= loss["during"] and loss["dropped"] > 0
            and abs(loss["source"] / 100 - loss["dropped"]) < 1):
        raise ValueError(f"{name}: inconsistent omissions")
    origin_path = path / "origins.csv.gz"
    with origin_path.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    if sha != summary["origins_sha256"]:
        raise ValueError(f"{name}: changed origin journal")
    counts, rows = Counter(), []
    with gzip.open(origin_path, "rt", newline="") as f:
        reader = csv.reader(f)
        if next(reader) != ["origin", "admitted_us", "materialized_us"]:
            raise ValueError("wrong observer columns")
        for origin, admission, output in reader:
            a = int(admission) if admission else None
            b = int(output) if output else None
            if ((a is not None and a < 0) or (b is not None and (a is None or b < a))):
                raise ValueError(f"{name}: invalid observation")
            counts[int(origin)] += 1
            rows.append((a, b if b is not None and b < (DURATION + DRAIN) * US else None))
    if counts != {i: reference["rate"] * DURATION // 20 for i in range(20)}:
        raise ValueError(f"{name}: unexpected input population {counts}")
    return dict(origins_sha256=sha, planned=len(rows), omissions=loss,
                links=link_stats(path / "proxy.json"),
                not_admitted=sum(a is None for a, _ in rows),
                late_admissions=sum(a is not None and a >= DURATION*US for a, _ in rows),
                all=summarize(rows, 0, DURATION), pre=summarize(rows, 0, FAULT),
                steady_pre=summarize(rows, 10, FAULT), loss=summarize(rows, FAULT, DURATION),
                windows=[summarize(rows, t, t+WINDOW) for t in range(0, DURATION, WINDOW)])


def draw(results, path, rate):
    """Vector original and 2x PNG. PyMuPDF is needed only for rendering."""
    import fitz

    def color(rgb):
        return tuple(bytes.fromhex(rgb)[i] / 255 for i in range(3))

    ink, muted, line = map(color, ("172F41", "466174", "DCE5EA"))
    colors = dict(zip(NAMES, map(color, ("007D72", "7047BB", "C7630D"))))
    doc = fitz.open()
    p = doc.new_page(width=840, height=787)
    fonts = {}
    for tag, file, builtin in [("reg", "Arial.ttf", "helv"), ("bold", "Arial Bold.ttf", "hebo")]:
        candidate = Path("/System/Library/Fonts/Supplemental") / file
        if candidate.is_file():
            fonts[tag] = tag, fitz.Font(fontfile=str(candidate))
            p.insert_font(fontname=tag, fontfile=str(candidate))
        else:
            fonts[tag] = builtin, fitz.Font(fontname=builtin)

    def text(x, y, s, size=11, c=ink, bold=False, align=0):
        tag, font = fonts["bold" if bold else "reg"]
        left = x - align * font.text_length(s, fontsize=size)
        p.insert_text((left, y), s, fontname=tag, fontsize=size, color=c)

    def stroke(x, y, u, v, c=line, width=.65, dash=None):
        p.draw_line((x, y), (u, v), color=c, width=width, dashes=dash)

    def mark(x, y, name):
        c = colors[name]
        if name == "Delugi":
            p.draw_circle((x, y), 3, color=c, width=1.6, fill=(1, 1, 1))
        elif name == "Raptr":
            p.draw_rect((x-2.7, y-2.7, x+2.7, y+2.7), color=c, width=1, fill=c)
        else:
            p.draw_polyline([(x, y-3.7), (x+3.7, y), (x, y+3.7), (x-3.7, y)],
                            color=c, fill=c, width=.9, closePath=True)

    left, right = 85, 798
    def x(t):
        return left + (right-left) * t / DURATION

    text(42, 34, "LOCAL REPLAY     /     20 VALIDATORS     /     FOUR REGIONAL DELAY PROFILES",
         10, muted, True)
    text(42, 65, "Throughput and latency under partial message loss", 23, ink, True)
    text(42, 87, f"{rate:,} tx/s offered    |    310 bytes per transaction    |    100 Mbit/s per sender    |    5 s windows", 11, muted)
    for name, at in zip(NAMES, (42, 151, 253)):
        stroke(at, 112, at+24, 112, colors[name], 2)
        mark(at+12, 112, name)
        text(at+31, 116, name, 11, colors[name], True)
    red = color("AB3F26")
    text(right, 116, "From 60 s, one sender drops 1 in 100 messages", 11, red, True, 1)

    def panel(top, title, metric, note):
        bottom = top + 147
        log = metric == "p50_ms"
        values = [r[metric] / (1000 if log else 1) for d in results.values()
                  for r in d["windows"] if r[metric] is not None]
        text(42, top-15, title, 13, ink, True)
        text(right, top-15, note, 10, muted, False, 1)
        p.draw_rect((x(FAULT), top, right, bottom), color=None, fill=color("FFF3EA"))
        if log:
            if not values or min(values) <= 0:
                raise ValueError("positive completed latencies required")
            ticks = [a*10.**b for b in range(-4, 4) for a in (1, 2, 5)]
            lo = max(t for t in ticks if t <= min(values)*.97)
            hi = min(t for t in ticks if t >= max(values)*1.05)
            ticks = [t for t in ticks if lo <= t <= hi]
            if len(ticks) > 8:
                ticks = [t for t in ticks if t in (lo, hi) or t in (.1, 1, 10, 100)]
            transform = math.log10
        else:
            lo = 0
            peak = max(values + [rate])
            step = next(s for s in (100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000)
                        if peak / s <= 6)
            hi = math.ceil(max(values + [rate])*1.04/step)*step
            ticks = list(range(0, hi+1, step))
            transform = float

        def y(value):
            return bottom - (transform(value) - transform(lo)) / (transform(hi)-transform(lo)) * (bottom-top)

        for t in ticks:
            stroke(left, y(t), right, y(t))
            text(left-9, y(t)+3.5, f"{t:g}" if log else f"{t:,}", 10, muted, False, 1)
        for t in range(0, DURATION+1, 10):
            if t == FAULT:
                stroke(x(t), top, x(t), bottom, red, 1.2, "[4 3] 0")
            else:
                stroke(x(t), top, x(t), bottom, line, .42)
            text(x(t), bottom+15, str(t), 10, red if t == FAULT else muted, t == FAULT, .5)
        if not log:
            stroke(left, y(rate), right, y(rate), muted, .9, "[2 3] 0")
        for name in reversed(NAMES):
            prev = None
            for r in results[name]["windows"]:
                value = r[metric]
                if value is None or (log and r["completed"] * 2 <= r["admitted"]):
                    prev = None
                    continue
                point = x((r["start_s"]+r["end_s"])/2), y(value/(1000 if log else 1))
                if prev:
                    stroke(*prev, *point, colors[name], 1.9)
                prev = point
        for name in reversed(NAMES):
            for r in results[name]["windows"]:
                if r[metric] is not None and (not log or r["completed"] * 2 > r["admitted"]):
                    mark(x((r["start_s"]+r["end_s"])/2), y(r[metric]/(1000 if log else 1)), name)

    panel(157, "Output throughput (tx/s)", "output_tps", "By completion time   /   Dotted line marks offered load")
    panel(365, "Median latency of completed transactions (s)", "p50_ms", "By admission time   /   Logarithmic scale")
    incomplete = [s for s in results["Raptr"]["windows"] if s["completed"] * 2 <= s["admitted"]]
    if incomplete and incomplete[-1]["end_s"] == DURATION:
        text(right-7, 382, "Too few Raptr completions", 9, colors["Raptr"], True, 1)
    text((left+right)/2, 546, "Time since load started (s)", 10.5, muted, True, .5)
    text(42, 576, "Protocol", 10, muted, True)
    for xval, title in zip([292, 414, 543, 668, right],
                           ["Drops / sends", "Pre p50", "Loss p50", "Loss p95", "Unfinished"]):
        text(xval, 576, title, 10, muted, True, 1)
    for i, name in enumerate(NAMES):
        row = results[name]
        y = 597+i*23
        stroke(42, y-14, right, y-14)
        text(42, y, name, 11, colors[name], True)
        n = row["omissions"]
        text(292, y, f"{n['dropped']:,} / {n['source']:,}", 11, ink, False, 1)
        for at, period, stat in [(414, "pre", "p50_ms"), (543, "loss", "p50_ms"), (668, "loss", "p95_ms")]:
            phase = row[period]
            num = phase[stat]
            eligible = num is not None and phase["completed"] * 2 > phase["admitted"]
            text(at, y, f"{num/1000:.3f} s" if eligible else "n/a", 11, ink, False, 1)
        text(right, y, f"{row['loss']['unfinished']:,}", 11, ink, False, 1)
    stroke(42, 655, right, 655)
    text(42, 677, "Pre covers 0-60 s. Loss covers 60-100 s. Drop counts cover only the affected sender during loss.", 10, muted)
    text(42, 694, "Latency spans admission to first origin output. Percentiles cover completions only and are hidden when at most half finish.", 10, muted)
    text(42, 711, "Unfinished counts loss-window admissions still pending after 21 s of drain. Drain outputs are excluded from throughput.", 10, muted)
    details = "     |     ".join(
        f"{name} {row['planned'] - row['not_admitted']:,}" for name, row in results.items())
    text(42, 728, f"Admitted out of {rate*DURATION:,} scheduled per protocol     /     " + details, 10, muted, True)
    text(42, 761, "Scaled local adaptation of Raptr Figure 4     /     One trial per protocol     /     Seed 91", 10, muted, True)
    doc.subset_fonts()
    doc.save(str(path / "figure4.pdf"), deflate=True, garbage=4)
    p.get_pixmap(matrix=fitz.Matrix(2, 2), alpha=False).save(str(path / "figure4.png"))
    doc.close()


def block_repairs(path):
    """Time to first request by the affected recipient, keyed by exact block ref."""
    frames = json.loads(path.read_text())["events"]
    receipts = []
    for t, src, dst, kind, dropped, refs in frames:
        if not dropped or kind != 1:
            continue
        ref, = refs
        req = next((a for a in frames if a[0] > t and a[1] == dst
                    and a[3] == 2 and ref in a[5]), None)
        repair = next((a for a in frames if a[0] > t and a[2] == dst and a[3] == 1
                       and not a[4] and ref in a[5]), None)
        receipts.append(dict(dropped_s=t, sender=src, recipient=dst, reference=ref,
                             request_s=req[0] if req else None,
                             request_wait_s=round(req[0]-t, 6) if req else None,
                             replacement_send_s=repair[0] if repair else None))
    return receipts


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("delugi", "raptr", "mysticeti", "output"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--rate", type=int, default=3600)
    args = cli.parse_args()
    reference = dict(duration_s=DURATION, drain_s=DRAIN, rate=args.rate, seed=91,
                     fault_at_s=FAULT, sender=0, loss=True, egress_mbps=100,
                     source_order=[0, 1, 2, 3] * 5)
    paths = (args.delugi, args.raptr, args.mysticeti)
    if len({(path / "omission/schedule.txt").read_bytes() for path in paths}) != 1:
        raise ValueError("different sender omission schedules")
    first = json.loads((args.delugi / "summary.json").read_text())
    reference.update(one_way_ms=first["one_way_ms"], regions=first["regions"])
    results = {name: read_run(folder, name, reference)
               for name, folder in zip(NAMES, paths)}
    results["Mysticeti-C"]["repair_observations"] = block_repairs(args.mysticeti / "events.json")
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / "windows.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, ["protocol", *results["Delugi"]["windows"][0]])
        writer.writeheader()
        for name, report in results.items():
            for win in report["windows"]:
                writer.writerow(dict(protocol=name, **win))
    (args.output / "comparison.json").write_text(json.dumps(
        {"settings": reference, "protocols": results}, indent=2) + "\n")
    draw(results, args.output, args.rate)


if __name__ == "__main__":
    main()
