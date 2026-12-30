"""Render Delugi robustness figures from local trial and replay CSVs.

Requires Matplotlib >= 3.8. Each input retains its own clock and scope. No
timing curve is generated from a formula. Output includes vector PDFs and
PNG previews, and a combined PDF when all panels are supplied.
"""
import argparse
import csv
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

if __package__:
    from .reduce import pair_key
else:
    from reduce import pair_key

INK, GRAY, GRID = "#152C42", "#465C6D", "#D6E0E7"
BLUE, TEAL, RUST, GOLD, PURPLE = "#0068A0", "#007763", "#AD430C", "#BD7900", "#735195"
COLORS = {"Delugi": BLUE, "Mysticeti-C": PURPLE, "Raptr": RUST}
MARKERS = {"Delugi": "o", "Raptr": "s", "Mysticeti-C": "^"}
STYLE = {"font.family": "DejaVu Sans", "font.size": 10, "axes.labelcolor": INK,
         "text.color": INK, "ytick.color": GRAY, "xtick.color": GRAY,
         "axes.edgecolor": GRID, "axes.linewidth": .75, "axes.spines.top": False,
         "axes.spines.right": False, "xtick.major.size": 0, "ytick.major.size": 0,
         "xtick.major.pad": 5, "ytick.major.pad": 6, "pdf.fonttype": 42,
         "svg.fonttype": "none", "figure.facecolor": "white", "axes.axisbelow": True}


def read(path):
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if not rows:
        raise ValueError(f"empty file {path}")
    return rows


def check(ok, context):
    if not ok:
        raise ValueError(context)


def numeric(row, col):
    value = float(row[col])
    check(math.isfinite(value), f"invalid {col} in {row}")
    return value


def one(values, context):
    unique = set(values)
    check(len(unique) == 1, f"{context}: expected one value, got {unique}")
    return unique.pop()


def page(title, description, tag):
    fig = plt.figure(figsize=(11.7, 6.25))
    fig.text(.042, .934, title, weight="bold", fontsize=17, va="center")
    fig.text(.958, .934, tag, color=GRAY, weight="bold", fontsize=10, ha="right", va="center")
    fig.text(.042, .873, description, color=GRAY, fontsize=10.5)
    fig.add_artist(Line2D([.042, .958], [.835, .835], transform=fig.transFigure,
                          color=GRID, lw=1.1))
    return fig


def section(fig, x, text):
    fig.text(x, .773, text, fontsize=12, weight="bold")


def note(fig, line1, line2):
    fig.add_artist(Line2D([.042, .958], [.136, .136], transform=fig.transFigure, color=GRID))
    fig.text(.042, .08, line1, fontsize=10)
    fig.text(.042, .036, line2, fontsize=9, color=GRAY)


def check_inputs(folder, filenames):
    obj = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    for name in filenames:
        with (folder/name).open("rb") as stream:
            check(hashlib.file_digest(stream, "sha256").hexdigest() == obj["outputs"][name],
                  f"changed replay data {folder}/{name}")


def lag_data(folder):
    check_inputs(folder, ["summary.csv", "commits.csv", "scan.csv"])
    summaries, events = read(folder / "summary.csv"), read(folder / "commits.csv")
    lags = [k for k in range(3, 32)
            if all((m*k + e) % 31 for m in range(1, 11) for e in range(11-m))]
    check(sorted(int(r["lag"]) for r in summaries) == lags, "incomplete lag sweep")
    scans = defaultdict(lambda: defaultdict(list))
    for r in read(folder / "scan.csv"):
        k, who = int(r["lag"]), int(r["observer"])
        check(0 <= who < 31 and int(r["target"]) == 32, "unexpected replay target")
        scans[k][who].append((int(r["horizon"])-int(r["target"]), r["status"]))
    check(sorted(scans) == lags, "missing scan events")
    by = defaultdict(list)
    for row in events:
        by[int(row["lag"])].append(row)
    check(sorted(by) == lags, "missing replay events")
    data = []
    for row in sorted(summaries, key=lambda r: int(r["lag"])):
        k = int(row["lag"])
        check((int(row["n"]), int(row["f"]), int(row["independent"])) == (31, 10, k-1),
              "unexpected committee or depth")
        commits = defaultdict(list)
        counts = defaultdict(int)
        seen = set()
        release = numeric(row, "release_ms")
        for e in by[k]:
            idx, observer = int(e["i"]), int(e["observer"])
            check(0 <= observer < 31 and 1 <= idx < k and (idx, observer) not in seen,
                  f"bad observer / successor at lag {k}")
            seen.add((idx, observer))
            check(numeric(e, "release_ms") == release, "unequal release in aligned replay")
            t = numeric(e, "commit_ms")
            counts[observer] += int(t < release)
            commits[idx].append(t)
        check(len(counts) == 30 and len(seen) == 30 * (k-1), f"missing correct observers for {k}")
        before = one(counts.values(), "aligned count")
        check(before == int(row["strict_before"]), "strict count mismatch")
        xs = [one(commits[i], "aligned commitment") for i in range(1, k)]
        check(xs == sorted(xs), "misordered independent commits")
        horizons = []
        check(len(scans[k]) == 21, f"missing correct scanners at lag {k}")
        for path in scans[k].values():
            path.sort()
            check([h for h, _ in path] == list(range(len(path))), "noncontiguous scan")
            first = next((h for h,s in path if s == "skip"), None)
            check(first is not None and all(s == ("undecided" if h < first else "skip")
                                          for h,s in path), "unresolved or regressing scan")
            horizons.append(first)
        distance = max(horizons)
        check(distance == int(row["distance"]), "summary does not match replayed horizons")
        check(distance >= k and int(row["expected_distance"]) == 10*k, "bad horizon record")
        data.append((k, xs, before, release, distance))
    return data


def lag_panel(folder):
    data = lag_data(folder)
    fig = page("History lag and ordered recovery",
               "31 replicas, f = 10    ·    δ = 10 ms, Δ = 100 ms    ·    Five admissible lags within one rotation",
               "APPENDIX D   /   SIGNED REPLAY")
    section(fig, .042, "(a)  Independent successors after one silent leader")
    section(fig, .614, "(b)  Recovery across spaced failures")
    left = fig.add_axes([.081,.245,.395,.404])
    right = fig.add_axes([.658,.245,.282,.404])
    release = one((r[3] for r in data), "shared first release")
    left.axvline(release, lw=1.5, ls=(0,(4,3)), color=TEAL)
    left.text(release, 1.065, f"First release  {release:g} ms",
              color=TEAL, transform=left.get_xaxis_transform(), ha="right", weight="bold")
    left.text(1.143, 1.065, "Before / depth", transform=left.transAxes, ha="center",
              size=9, color=BLUE, weight="bold")
    right.text(.0, 1.065, "Measured horizon", transform=right.transAxes, color=RUST, weight="bold")
    for axis in (left, right):
        axis.set_ylim(len(data)-.5,-.5)
        axis.set_yticks(range(len(data)), [f"λ = {row[0]}" for row in data])
        axis.grid(axis="x", color=GRID, lw=.65)
        axis.spines["left"].set_visible(False)
    for y,(k, times, before, rel, distance) in enumerate(data):
        left.axhline(y, color=GRID, linewidth=.45, zorder=0)
        left.scatter(times, [y]*len(times), s=43, ec=BLUE, lw=1.25, zorder=4,
                     fc=[BLUE if t < rel else "white" for t in times])
        left.text(1.143,y,f"{before} / {k-1}",ha="center",va="center",color=BLUE,
                  transform=left.get_yaxis_transform(),weight="bold",size=11)
        right.barh(y,distance,color=RUST,height=.32)
        right.plot([10*k]*2,[y-.24,y+.24],color=INK,lw=1.5)
        right.text(distance+6,y,str(distance),va="center",weight="bold",color=RUST)
    left.set_xlim(0, max(250, max(max(r[1]) for r in data)+10))
    right.set_xlim(0,max(245,max(r[4] for r in data)+30))
    left.set_xlabel("Time since entry into the silent round (ms)",labelpad=9)
    right.set_xlabel("Minimum sufficient scan distance (rounds)",labelpad=9)
    note(fig,"Each dot is a direct commit. Filled dots precede the first ordered release. Open dots tie or follow it.",
         "Panel (b) uses a separate selective send and ten faulty leader positions for each lag. The dark tick marks the predicted distance fλ.")
    return fig


def order_data(folder):
    for engine in ("silent","simple"):
        check_inputs(folder/engine, ["summary.csv"])
    rows = read(folder / "silent" / "summary.csv") + read(folder / "simple" / "summary.csv")
    by = {}
    for r in rows:
        if int(r["n"]) != 31:
            continue
        check(int(r["hop_ms"]) == 10, "unequal network delay")
        name = r["protocol"]
        delta = int(r["Delta_ms"])
        case = r["case"]
        s = int(r["successor"])
        check(s in (1,2) and case in ("healthy","silent"), "unexpected scenario")
        key = (name, case, s, delta)
        check(key not in by, f"duplicate row {key}")
        times = [numeric(r, k) for k in ("propose_ms","commit_ms","release_ms")]
        check(times == sorted(times), f"ill-ordered endpoints {key}")
        by[key] = times
    ds = [20,50,100,150,200]
    protocols = list(dict.fromkeys(r[0] for r in by))
    check(len(protocols) == 4 and "Delugi" in protocols, f"incomplete protocol set {protocols}")
    check(len(by) == 4*len(ds)*len(protocols) and {key[3] for key in by} == set(ds),
          "missing or unexpected Δ")
    one((int(r["j"]) for r in rows if int(r["n"]) == 31), "different failed slot")
    return by, ds, protocols


def ordering_panel(folder):
    by, ds, names = order_data(folder)
    fig = page("One silent leader after five healthy rounds",
               "31 replicas    ·    Ready inputs    ·    δ = 10 ms    ·    Elapsed time from entry into the failed round",
               "ORDERING   /   VIRTUAL TIME")
    section(fig, .042, "(a)  First two honest successors at Δ = 100 ms")
    section(fig, .603, "(b)  First successor as Δ grows")
    left = fig.add_axes([.212,.245,.332,.412])
    right = fig.add_axes([.662,.245,.290,.412])
    series = []
    for name in names:
        if name == "Delugi":
            series.append((0,name,BLUE,"Delugi"))
        elif "Moonshot" in name:
            if "2" in name:
                series.append((1,name,TEAL,"Moonshot 2Δ / 3Δ"))
            else:
                series.append((2,name,PURPLE,"Moonshot 3Δ"))
        elif "Simple" in name:
            series.append((3,name,RUST,"Simple-IT 8Δ"))
        else:
            raise ValueError(name)
    series.sort()
    check([s[0] for s in series] == list(range(4)), "ambiguous legend")
    max_l = max(by[k][2] for k in by if k[1] == "silent" and k[3] == 100)
    left.set_xlim(0,max_l*1.185)
    left.set_ylim(3.51,-.51)
    left.set_yticks([])
    left.spines["left"].set_visible(False)
    left.grid(axis="x", color=GRID, lw=.65)
    left.set_xlabel("Time (ms)",labelpad=9)
    left.xaxis.set_major_locator(MaxNLocator(6))
    for order,name,color,short in series:
        left.text(-.51,order,short,fontsize=9.5,color=color,weight="bold",ha="left",va="center",
                  transform=left.get_yaxis_transform())
        if order > 0:
            left.axhline(order-.5,color=GRID,lw=.6)
        for s,off in [(1,-.19),(2,.19)]:
            y = order + off
            p,c,r = by[name, "silent", s, 100]
            left.text(-.046,y,f"+{s}",va="center",ha="right",color=GRAY,fontsize=9,
                      transform=left.get_yaxis_transform())
            left.plot([p,c],[y,y],color=color,lw=1.8)
            left.plot([c,r],[y,y],color=color,lw=1.4,ls=":")
            left.scatter([p],[y],marker="|",s=100,color=color,lw=1.6,zorder=5)
            left.scatter([r],[y],s=65,facecolor="white",edgecolor=color,lw=1.2,zorder=4)
            left.scatter([c],[y],s=16,facecolor=color,edgecolor="none",zorder=5)
            left.annotate(f"{r:g}",(r,y),xytext=(9,0),textcoords="offset points",
                          color=color,weight="bold",fontsize=9,va="center")
        ys = [by[name,"silent",1,d][2] for d in ds]
        right.plot(ds,ys,color=color,marker=["o","x","s","^"][order],ms=5.5,
                   lw=1.6,linestyle=["-","--","-","-"][order],label=short)
    right.plot(ds,[by["Delugi","silent",1,d][1] for d in ds],color=BLUE,linestyle=":",lw=2.0)
    right.set_xticks(ds)
    right.set_xlim(11,208)
    right.grid(axis="y",color=GRID,lw=.65)
    right.set_ylim(bottom=0)
    right.set_xlabel("Configured bound Δ (ms)",labelpad=9)
    right.set_ylabel("Time (ms)",labelpad=8)
    for x,text,marker,fc in [(.048,"Proposal","|",INK),(.135,"Commit","o",INK),(.22,"Release","o","white")]:
        fig.add_artist(Line2D([x],[.708],ls="none",marker=marker,ms=8 if marker=="|" else 5,
                              mfc=fc,mec=INK,transform=fig.transFigure))
        fig.text(x+.012,.708,text,fontsize=9.2,va="center")
    fig.text(.311,.708,"Numbers show release time in ms.",fontsize=9.2,va="center",color=GRAY)
    fig.text(.603,.708,"Release times and Delugi’s direct commit (dotted).",fontsize=9.2,va="center",color=GRAY)
    t1,t2 = (by["Delugi","silent",s,100] for s in (1,2))
    gaps = [by[series[1][1],"silent",1,d][2]-by["Delugi","silent",1,d][2] for d in ds]
    difference = one(gaps,"changing release gap")
    note(fig,f"Delugi commits at {t1[1]:g} and {t2[1]:g} ms. Its first release precedes optimized Commit Moonshot by {difference:g} ms at every tested Δ.",
         "Times use the last correct replica. A dot inside a ring marks simultaneous commit and release. Simple-IT uses Opt-Mempool with Opt-RBC.")
    return fig


def native_data(folder):
    meta = read(folder/"trials.csv")
    trials = {m["trial"]:m for m in meta}
    check(len(trials) == len(meta), "duplicate trial")
    for m in meta:
        check(m["protocol"] in COLORS and m["case"] in ("loss","control","delay"),"unknown trial")
        check(int(m["n"]) == 20 and int(m["bytes"]) == 310, "incompatible workload")
        check(int(m["complete"]) <= int(m["admitted"]) <= int(m["planned"]), "invalid coverage")
    for case, expected in (("loss",set(COLORS)),("delay",{"Delugi","Raptr"})):
        selected = [m for m in meta if m["case"] == case]
        check({m["protocol"] for m in selected} == expected, f"incomplete {case} comparison")
        for key in ("rate", "topology", "duration_s", "start_s", "stop_s", "source", "delay_ms",
                    "egress_mbps", "seed", "drain_s", "early_peer"):
            one([m[key] for m in selected],f"mismatched {case} {key}")
        for m in selected:
            controls = [other for other in meta if other["case"]=="control" and
                        other["experiment"]==case and pair_key(m)==pair_key(other)]
            check(len(controls)==1 and m["binary_sha256"],
                  f"expected one matched {case} control for {m['protocol']}")
    for table in ("events","windows"):
        bins = {(r["end_s"], r["start_s"]) for r in read(folder/f"{table}.csv")}
        check(all(float(end)>float(start) for end,start in bins),f"invalid {table} span")
    return trials


def draw_series(axis, rows, metric, bucket, palette, *, line="solid", alpha=1):
    from statistics import median
    lookup = defaultdict(lambda:defaultdict(list))
    for r in rows:
        x = (numeric(r,"start_s")+numeric(r,"end_s"))/2
        value = r[metric]
        lookup[r["protocol"]][x].append(float(value) if value else math.nan)
    for name in palette:
        if not lookup[name]:
            continue
        xs, ys = [], []
        for x, sample in sorted(lookup[name].items()):
            xs.append(x)
            ys.append(median(sample) if all(map(math.isfinite, sample)) else math.nan)
        axis.plot(xs,ys,marker=MARKERS[name],
                  markersize=3.1, lw=1.35, linestyle=line, color=palette[name], alpha=alpha,
                  label=name, zorder=4 if name=="Delugi" else 3)
    axis.grid(axis="y",color=GRID,lw=.65)
    axis.set_ylabel(bucket, labelpad=7)
    axis.yaxis.set_major_locator(MaxNLocator(4))
    axis.xaxis.set_major_locator(MaxNLocator(6))


def native_panel(root):
    folder = root/"native"
    trials = native_data(folder)
    loss = [m for m in trials.values() if m["case"]=="loss"]
    delay = [m for m in trials.values() if m["case"]=="delay"]
    windows = [r for r in read(folder/"windows.csv") if r["case"]=="loss"]
    events = [r for r in read(folder/"events.csv") if r["case"]=="delay"]
    l,d = loss[0],delay[0]
    def matched(rows, examples):
        controls = {k for k, t in trials.items() if t["case"]=="control" and
                    any(pair_key(t)==pair_key(m) for m in examples)}
        return [r for r in rows if r["trial"] in controls]
    wc = matched(read(folder/"windows.csv"), loss)
    ec = matched(read(folder/"events.csv"), delay)
    at, until, length = (numeric(l,k) for k in ("start_s","stop_s","duration_s"))
    hold = numeric(d,"delay_ms")
    events = [r for r in events if numeric(r,"start_s") < hold/1000+2]
    ec = [r for r in ec if numeric(r,"start_s") < hold/1000+2]
    fig = page("What happens when publications arrive late or go missing?",
               "20 replicas on one host    ·    Emulated regional delays    ·    310 encoded bytes per transaction",
               "DISSEMINATION   /   LOCAL")
    section(fig, .042, "(a)  Loss from one sender")
    section(fig, .546, "(b)  One delayed publication")
    fig.text(.042,.719,f"1% of initial copies from one producer  ·  {l['rate']} tx/s",size=9.7,color=GRAY)
    fig.text(.546,.719,f"{hold/1000:g} s hold to 18 peers  ·  Other producers only  ·  {d['rate']} tx/s",size=9.7,color=GRAY)
    for a,x,rows in ((0,.112,windows),(1,.604,events)):
        for b,y,metric,label in [(0,.53,"output_tps","Output (tx/s)"), (1,.291,"p50_ms","Latency (ms)")]:
            ax = fig.add_axes([x,y,.347,.153])
            draw_series(ax,ec if a else wc,metric,label,COLORS,line="--",alpha=.4)
            draw_series(ax,rows,metric,label,COLORS)
            ax.margins(y=.09)
            ax.set_ylim(bottom=0)
            start,end = (at,until) if a==0 else (0,hold/1000)
            ax.axvspan(start,end,color="#E4EAF0",lw=0,zorder=-1)
            ax.axvline(start,c=GRAY,lw=.7,ls="--")
            ax.set_xlim((0,length) if a==0 else (min(numeric(r,"start_s") for r in rows),
                                               max(numeric(r,"end_s") for r in rows)))
            if b==0:
                ax.tick_params(labelbottom=False)
            else:
                ax.set_xlabel(["Elapsed time (s)","Time since target publication (s)"][a],labelpad=6)
    fig.legend(handles=[Line2D([],[],color=c,marker=MARKERS[name],label=name,lw=1.5,ms=4)
                        for name,c in COLORS.items()]
                       +[Line2D([],[],ls="--",color=GRAY,label="Healthy control"),Patch(facecolor="#E4EAF0",label="Impairment")],
               frameon=False,ncol=5,loc="center",bbox_to_anchor=(.5,.161),fontsize=9.5)
    coverage = min(100*numeric(r,"completed")/numeric(r,"admitted") for r in windows+events+wc+ec
                   if int(r["admitted"]) > 0)
    def width(rows):
        return max(numeric(r,"end_s")-numeric(r,"start_s") for r in rows)
    note(fig, "Output counts each transaction once at its origin. Median latency measures completed transactions grouped by admission time.",
         f"Minimum completion per window {coverage:.2f}%. Windows span {width(windows):g} s at left and {width(events):g} s at right. Mysticeti-C publications include DAG metadata.")
    return fig



def mechanism_panel(root):
    """An annotated trace of the single-batch delay, with per-origin costs."""
    from statistics import median
    folder = root/"native"
    meta = [m for m in read(folder/"trials.csv") if m["case"]=="delay"]
    check(len(meta)==2 and all(int(m["released"])==18 for m in meta), "incomplete delay trials")
    hold = one((numeric(m,"delay_ms") for m in meta),"inconsistent hold")/1000
    src = [r for r in read(folder/"source.csv") if r["case"]=="delay"]
    front = [r for r in read(folder/"frontiers.csv") if int(r["during"]) and r["case"]=="delay"]
    raptr = [r for r in read(folder/"prefixes.csv") if r["case"]=="delay"]
    check(len(front)>0 and sorted(int(r["replica"]) for r in raptr)==list(range(20)), "trace coverage")
    details = raptr[0]
    check(all(r["full_ms"] and r["first_prefix"] == details["first_prefix"] for r in raptr),
          "need per-replica reporting for mixed commit outcomes")
    first,rank = int(details["first_prefix"]),int(details["rank"])
    check(0 < first < rank <= 8 and int(details["supporting"])<int(details["required"]),
          "different prefix outcome requires different annotation")
    advancing = sum(int(r["other_advanced"])==19 and not int(r["included"]) for r in front)
    fig = page("Who waits for the delayed batch?",
               f"One publication held for {hold:g} s on 18 of 19 outbound paths    ·    All replicas honest    ·    Repair traffic allowed",
               "DISSEMINATION   /   TRACE")
    section(fig, .042, "(a)  Raptr’s first commit and extension")
    section(fig, .526, "(b)  Latency at the affected producer")
    left = fig.add_axes([.098,.320,.363,.37])
    right = fig.add_axes([.59,.320,.355,.37])
    left.set_ylim(.35,20.65)
    left.set_yticks([1,5,10,15,20])
    left.set_ylabel("Replicas by first commit time",labelpad=7)
    left.grid(axis="x",color=GRID,lw=.65)
    left.set_xlabel("Time since proposal (ms)",labelpad=6)
    for y, r in enumerate(sorted(raptr,key=lambda r:numeric(r,"initial_ms")),1):
        xs = [numeric(r,k) for k in ("initial_ms","full_ms")]
        left.plot(xs,[y,y],lw=1.5,color="#DAB8A4")
        left.scatter(xs,[y,y],s=22,fc=[RUST,"white"],ec=RUST,zorder=4,lw=1.2)
    left.legend(handles=[Line2D([],[],ls="none",marker="o",ms=5,
                         color=RUST,mfc=c,label=f"{q} of 8 subblocks") for q,c in [(first,RUST),(8,"white")]],
                frameon=False,loc="lower right",fontsize=9,handletextpad=.25)
    right.axvspan(0,hold,color="#E4EAF0",lw=0,zorder=-1)
    right.grid(axis="y",color=GRID,lw=.65)
    for protocol in ("Delugi","Raptr"):
        entries = [r for r in src if r["protocol"]==protocol]
        check(entries and all(r["latency_ms"] for r in entries),"unresolved producer transactions")
        right.scatter([numeric(r,"admission_s") for r in entries],[numeric(r,"latency_ms")/1000 for r in entries],
                      marker=MARKERS[protocol],s=14,c=COLORS[protocol],label=protocol,zorder=3)
    right.legend(frameon=False,loc="upper right",fontsize=9)
    right.set_ylim(bottom=0)
    right.set_xlim(-2,hold+2)
    right.set_ylabel("Transaction latency (s)",labelpad=7)
    right.set_xlabel("Admission relative to publication (s)",labelpad=6)
    right.yaxis.set_major_locator(MaxNLocator(5))
    delay = median(numeric(r,"extension_ms") for r in raptr)
    fig.text(.042,.195,f"The first commit voter saw {details['supporting']} of {details['received']} votes cover subblock {rank}.",weight="bold",size=9.5)
    fig.text(.042,.158,f"Raptr needed {details['required']}. The median wait for the full prefix was {delay:.0f} ms.",size=9.4)
    fig.text(.526,.195,f"{advancing} of {len(front)} Delugi proposals advanced all 19 other streams",weight="bold",size=9.5)
    fig.text(.526,.158,"without this batch. Its stream waited for the missing height.",size=9.4)
    note(fig,"Each segment compares two commits at the same Raptr replica. Each point at right is one transaction from the delayed producer.",
         "Time origins differ across panels. The extension is a within-block interval. The scatter shows admission to first local output in each delay trial.")
    return fig


def export(panels, folder, output):
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"inputs": {}, "panels": list(panels)}
    with plt.rc_context(STYLE):
        with PdfPages(output / "review.pdf", metadata={"Title":"Delugi robustness experiments",
                                                        "CreationDate":None}) as review:
            for key, make in panels.items():
                fig = make(folder)
                review.savefig(fig)
                fig.savefig(output / (key+".pdf"), metadata={"CreationDate":None})
                fig.savefig(output / (key+".png"), dpi=180)
                plt.close(fig)
    for p in sorted(folder.glob("*/*.csv")):
        manifest["inputs"][str(p.relative_to(folder))] = hashlib.sha256(p.read_bytes()).hexdigest()
    manifest["plot_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    (output/"figures.json").write_text(json.dumps(manifest, sort_keys=True, indent=2)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    available = {"dissemination": native_panel, "delay-trace": mechanism_panel,
                 "ordering": ordering_panel, "history-lag": lambda p: lag_panel(p/"lag")}
    parser.add_argument("--panels", nargs="+", choices=available, default=list(available))
    args = parser.parse_args()
    export({k:available[k] for k in args.panels}, args.data, args.out)
