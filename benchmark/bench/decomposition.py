"""Offline, transaction-weighted latency bars from hash-checked Fabric trials."""
from collections import defaultdict
import csv
import json
from pathlib import Path

from .config import ROOT  # Make the repository scripts importable.
from . import role_plot
import campaign_plot
import sweep_results
from stage_summary import COMMON, LEADER

COLORS = dict(zip((*COMMON, LEADER[0]), ('#117A77', '#55BDB2', '#3C558A', '#E49742', '#9164AD')))
FIELDS = ('trial_id', 'protocol', 'nodes', 'case', 'phase', 'repeat', 'rate', 'status',
          'duration_s', 'useful_transaction_bytes', 'scheduled', 'admitted', 'completed',
          'unadmitted', 'admitted_unfinished', 'actual_offered_tps', 'admission_tps', 'goodput_tps',
          'signature_mode', 'threshold_lanes_only', 'use_fast_path', 'proposal_compression', 'compact_vote',
          'result_sha256')
CONTRACT = ('Each bar is a transaction-weighted arithmetic mean from admission to verified origin output. '
            'Only completions with every local boundary enter a bar. Missing stages are unavailable. '
            'Output throughput is measured inside the load window. Coverage includes drain.')


def _records(parser):
    for source in parser.rows:
        row = {k: source.get(k) for k in FIELDS}
        if 'trial_vcpus' in source:
            row['trial_vcpus'] = source['trial_vcpus']
        if 'tcp_window' in source or 'trial_vcpus' in source:
            row['tcp_treatment'] = sweep_results.treatment_label(source)
            row['tcp_configured_sample_ms'] = source.get('tcp_window', {}).get('sample_ms')
        stages = parser.stages.get(row['trial_id'])
        if stages:
            row.update(stages)
            row['coverage'] = 'complete' if row['covered'] == row['scheduled'] and row['covered'] else (
                'partial' if row['covered'] else 'empty')
        else:
            row['coverage'] = 'unavailable' if row['status'] in sweep_results.SUCCESS else row['status']
        yield row


def _draw(rows, title, stem):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    protocols = list(dict.fromkeys(r['protocol'] for r in rows))
    order = sorted(rows, key=lambda r: (protocols.index(r['protocol']), r['rate'] or 0))
    x = [i + .6 * protocols.index(r['protocol']) for i, r in enumerate(order)]
    # At 50k tx/s each coverage count can be seven digits long.
    spacing = 1.55 if any(r.get('tcp_treatment') for r in rows) else 1.05
    fig, ax = plt.subplots(figsize=(max(9, spacing * (x[-1]+2)), 5.5))
    fig.subplots_adjust(top=.73, bottom=.24, left=.085, right=.975)
    fig.text(.04, .927, 'Admission to verified origin output', fontsize=16, weight='bold', color='#192F47')
    fig.text(.04, .867, title, fontsize=10, color='#364F68')
    top = max([r.get('mean_ms') or 0 for r in rows] + [1])
    used = set()
    labels = []
    for position, row in zip(x, order):
        height = 0
        for stage in row.get('stages', []):
            if stage['mean_ms'] is None:
                break
            used.add(stage['stage'])
            ax.bar(position, stage['mean_ms'], bottom=height, width=.67,
                   color=COLORS[stage['stage']], zorder=3)
            height += stage['mean_ms']
        partial = row['coverage'] != 'complete'
        label = f"{height:,.1f}" if row.get('covered') else 'N/A'
        ax.text(position, height+.025*top, label, ha='center', va='bottom', fontsize=9,
                color='#994511' if partial else '#192F47', weight='bold')
        rate = f"{row['rate']:,}" if row['rate'] is not None else '–'
        output = f"{row['goodput_tps']:,.0f}" if row['goodput_tps'] is not None else '–'
        coverage = (f"{row['covered']:,}/{row['scheduled']:,}" if 'covered' in row else row['coverage'])
        treatment = row['tcp_treatment'] + '\n' if row.get('tcp_treatment') else ''
        labels.append(f"{treatment}{rate}\n{output}\n{coverage}")
    for p in protocols:
        group = [pos for pos, row in zip(x, order) if row['protocol'] == p]
        name = campaign_plot.PROFILES.get(p, (p,))[0]
        if len(group) == 1:
            name = name.replace(' ', '\n', 1)
        ax.text((group[0]+group[-1])/2, 1.04, name, ha='center', va='bottom',
                transform=ax.get_xaxis_transform(), fontsize=9, weight='bold', color='#192F47')
        if p != protocols[-1]:
            ax.axvline(group[-1]+.8, linewidth=.8, color='#DCE3E8')
    ax.set(xlim=(x[0]-.68, x[-1]+.68), ylim=(0, top*1.2), ylabel='Mean latency (ms)')
    ax.set_xticks(x, labels, fontsize=8, linespacing=1.6)
    ax.tick_params(length=0, pad=7, colors='#364F68')
    for label, row in zip(ax.get_xticklabels(), order):
        if row['coverage'] != 'complete':
            label.set_color('#994511')
    ax.set_axisbelow(True)
    ax.grid(axis='y', color='#E2E9EE', linewidth=.7)
    for spine in ax.spines.values():
        spine.set_visible(False)
    if used:
        fig.legend(handles=[Patch(color=color, label=name) for name, color in COLORS.items() if name in used],
                   loc='upper center', bbox_to_anchor=(.5,.856), ncol=5, fontsize=9, frameon=False)
    fig.text(.04, .065, 'Below each bar, offered tx/s, output tx/s in the load window, then covered / scheduled through drain.',
             color='#364F68', fontsize=9)
    fig.text(.04, .025, 'Amber labels indicate partial or unavailable data. N/A means no stage mean can be reported.',
             color='#994511', fontsize=9)
    files = []
    try:
        for ext in ('.pdf', '.png'):
            path = stem.with_suffix(ext)
            fig.savefig(path, dpi=180, bbox_inches='tight')
            files.append(str(path))
    finally:
        plt.close(fig)
    return files


def render(parser, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    rows = list(_records(parser))
    if not rows:
        raise ValueError('campaign has no retained rows')
    report = directory/'decomposition.json'
    table = directory/'decomposition.csv'
    report.write_text(json.dumps(dict(plan_sha256=parser.plan['plan_sha256'], contract=CONTRACT,
                                     campaign_status=parser.state['status'], trials=rows),
                                 indent=2, allow_nan=False)+'\n')
    with table.open('w', newline='') as stream:
        fields = (*FIELDS, *role_plot.tcp_fields(rows), 'coverage', 'covered', 'total_us', 'mean_ms')
        writer = csv.DictWriter(stream, [*fields, 'excluded', 'stage', 'stage_sum_us', 'stage_mean_ms'])
        writer.writeheader()
        for row in rows:
            base = {k: row.get(k) for k in fields}
            base['excluded'] = json.dumps(row.get('excluded'), sort_keys=True)
            for stage in row.get('stages') or [{}]:
                writer.writerow(dict(base, stage=stage.get('stage'), stage_sum_us=stage.get('sum_us'),
                                     stage_mean_ms=stage.get('mean_ms')))
    groups = defaultdict(list)
    for row in rows:
        groups[row['nodes'], row['case'], row['repeat']].append(row)
    files = [str(report), str(table)]
    if any(r.get('role_timing') for r in rows):
        files.append(role_plot.table(rows, directory/'role-timing.csv'))
    for index, ((nodes, case, repeat), group) in enumerate(groups.items(), 1):
        title = (f"{nodes} replicas   /   {case}   /   run {repeat}   /   "
                 f"{group[0]['useful_transaction_bytes']} useful bytes   /   {group[0]['duration_s']} s load")
        files.extend(_draw(group, title, directory/f'decomposition-{index:02d}'))
        if any(r.get('role_timing') for r in group):
            files.extend(role_plot.draw(group, title, directory/f'role-timing-{index:02d}'))
    return dict(files=files, trials=len(rows), plotted=sum(bool(r.get('covered')) for r in rows),
                complete=sum(r['coverage'] == 'complete' for r in rows), no_cloud_calls=True)
