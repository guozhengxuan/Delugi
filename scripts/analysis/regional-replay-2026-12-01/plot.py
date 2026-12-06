"""Draw timelines from request-weighted native measurements for healthy runs."""
import json
import argparse
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

HERE = Path(__file__).resolve().parent

def read(path):
    return json.loads(path.read_text())

def stage(report, name):
    return report["stages"][name]["mean_ms"][1]

def draw(source, output):
    prior=read(HERE.parent/"delta-wan-2026-11-18"/"utc-comparison.json")
    local={p:read(source/f"{p}-healthy.json")["healthy"] for p in ("delugi","raptr")}
    fig, axes=plt.subplots(1,2,figsize=(11.4,3.5), gridspec_kw={"width_ratios":[1.08,1]},
                          layout="constrained")
    ax=axes[0]
    colors=["#e1ae57","#4f83a5","#24634f"]
    names=["Admission → broadcast","Broadcast → first proposal","First proposal → output"]
    for y,(study,protocol) in enumerate(((local,"delugi"),(local,"raptr"),(prior,"delugi"),(prior,"raptr"))):
        result=study[protocol]
        offset=0
        for color,key in zip(colors,("admit_to_broadcast","broadcast_to_first_emission","first_emission_to_output")):
            val=stage(result,key)
            ax.barh(y,val,left=offset,height=.53,color=color)
            if val>32:
                ax.text(offset+val/2,y,f"{val:.0f}",color="white" if color!=colors[0] else "#302718",va="center",ha="center",fontsize=8.5)
            offset+=val
        ax.text(offset+6,y,f"{offset:.1f}",va="center",fontsize=8)
    ax.invert_yaxis()
    ax.set_yticks(range(4),["Local Delugi","Local Raptr","WAN Delugi","WAN Raptr"])
    ax.set_title("Admission to verified output",loc="left",fontsize=11)
    ax.set_xlabel("Mean latency per request (ms)")
    ax.margins(x=.14)
    fig.legend(handles=[Patch(facecolor=c,label=l) for c,l in zip(colors,names)],
               loc="outside lower center",ncol=3,frameon=False,fontsize=8.5)
    ax=axes[1]
    rows=[
        ("Delugi · to productive REPORT","delugi","broadcast_to_winning_report"),
        ("To first remote OBS","delugi","report_to_first_selected_remote_obs_mailbox"),
        ("To second remote OBS","delugi","first_to_second_selected_remote_obs_mailbox"),
        ("Second OBS to proposal","delugi",None),
        ("Raptr · to leader payload receipt","raptr","broadcast_to_winner_payload"),
        ("Receipt to payload pull","raptr","winner_payload_to_pull"),
        ("Pull to proposal","raptr",None),
    ]
    offset=0
    for y,(label,protocol,key) in enumerate(rows):
        if y==4:
            offset=0
        rs=local[protocol]
        if key:
            val=stage(rs,key)
        elif protocol=="delugi":
            val=stage(rs,"second_selected_remote_obs_mailbox_to_pool")+stage(rs,"pool_to_construct")+stage(rs,"construct_to_emit")
        else:
            val=stage(rs,"winning_pull_to_select")+stage(rs,"select_to_emit")
        ax.barh(y,val,left=offset,height=.53,color="#54859e" if protocol=="delugi" else "#c48944")
        offset += val
        ax.text(offset+3,y,f"{val:.1f}",va="center",fontsize=8)
    ax.axhline(3.5,linewidth=.7,color="#bac1c4")
    ax.invert_yaxis()
    ax.set_yticks(range(len(rows)),[r[0] for r in rows])
    ax.set_title("Local broadcast to first including proposal",loc="left",fontsize=11)
    ax.set_xlabel("Cumulative elapsed time (ms)")
    ax.margins(x=.13)
    for ax in axes:
        ax.spines[["right","top","left"]].set_visible(False)
        ax.tick_params(axis="y",length=0)
        ax.grid(axis="x",color="#dbdfe1",lw=.6)
        ax.set_axisbelow(True)
    for extension in ("png","pdf"):
        fig.savefig(output/f"latency-phases.{extension}",dpi=165)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, default=HERE)
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args=parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    draw(args.source_dir, args.output_dir)
