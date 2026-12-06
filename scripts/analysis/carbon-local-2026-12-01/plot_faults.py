"""Render paired local fault results from the checked-in reductions."""
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent

def read(name):
    return json.loads((HERE / name).read_bytes())

def label_bars(ax, bars, labels):
    for bar, label in zip(bars, labels):
        ax.annotate(label, (bar.get_x() + bar.get_width()/2, bar.get_height()),
                    xytext=(0, 5), textcoords='offset points', ha='center', fontsize=10)

def main():
    fig, axes = plt.subplots(1, 3, figsize=(11.8, 3.6), constrained_layout=True)
    colors = ['#26685e', '#777b86']
    cases = [r for r in read('prefix-ablation.json')['endpoint_ablation'] if not r['exact']]
    n = sum(r['active_coordinates'] for r in cases)
    totals = [sum(r[k] for r in cases) for k in ('same_pool_ancestry_advances','same_pool_exact_advances')]
    a = axes[0]
    bars = a.bar(['Delugi\nMMR','Exact-endpoint\nablation'], [100*v/n for v in totals], color=colors, width=.6)
    label_bars(a,bars,[f'{v}/{n}' for v in totals])
    a.set(ylabel='Active coordinates advanced (%)',ylim=(0,114),title='Unequal stream heights')
    sparse = read('mysticeti-sparse.json')['runs']
    delugi = read('delugi-sparse.json')['runs']
    a = axes[1]
    healthy = [delugi[0]['direct_after_proposal_us']['p99']/1000, sparse['healthy']['commit_after_leader_block_ms']['p99']]
    faulty = [delugi[1]['direct_after_proposal_us']['p99']/1000, sparse['sparse']['commit_after_leader_block_ms']['p99']]
    for dx, vals, color, name in [(-.17,healthy,'#a1c7c0','Healthy'),(.17,faulty,'#26685e','Six copy omissions')]:
        bars=a.bar([dx,1+dx], vals, width=.31,color=color,label=name)
        label_bars(a,bars,[f'{v:g}' for v in vals])
    a.set(xticks=[0,1],xticklabels=['Delugi','Mysticeti-C'],ylim=(0,102),
          ylabel='Native proposal-to-commit p99 (ms)',title='Sparse payload omission')
    a.legend(loc='upper left',frameon=False,fontsize=8)
    m=read('moonshot-regional.json')['cases']['five-split-leaders']
    a=axes[2]
    for dx, keys, color, name in [
        (-.17,('delugi_originals_committed','moonshot_originals_committed'),'#26685e','Original proposal'),
        (.17,('delugi_unique_honest_values_delivered','moonshot_unique_honest_values_committed'),'#a1c7c0','Same content')]:
        values=[m[key] for key in keys]
        bars=a.bar([dx,1+dx],values,width=.31,color=color,label=name)
        label_bars(a,bars,[str(v) for v in values])
    a.set(xticks=[0,1],xticklabels=['Delugi','Commit Moonshot'],ylim=(0,16),
          ylabel='Honest views (11 total)',title='Five equivocating leaders')
    a.legend(loc='upper left',frameon=False,fontsize=8)
    for a in axes:
        a.spines[['top','right']].set_visible(False)
        a.grid(axis='y',alpha=.2)
        a.set_axisbelow(True)
        a.set_title(a.get_title(),fontweight='bold',fontsize=11,pad=8)
    fig.savefig(HERE/'paired-faults.png',dpi=180)
    plt.close(fig)

if __name__=='__main__':
    main()
