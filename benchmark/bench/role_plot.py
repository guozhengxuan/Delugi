"""Local protocol work, measured per completed operation rather than per transaction."""
import csv
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

from .config import ROOT  # Make the repository scripts importable.
import campaign_plot
from role_summary import PROPOSER, VOTER

IDENTITY = ('trial_id', 'protocol', 'nodes', 'case', 'repeat', 'rate', 'duration_s',
            'useful_transaction_bytes', 'signature_mode', 'threshold_lanes_only',
            'use_fast_path', 'proposal_compression', 'compact_vote', 'result_sha256')
METRICS = ('observers', 'count', 'total_ns', 'min_ns', 'max_ns', 'mean_ms',
           'p50_upper_ms', 'p95_upper_ms', 'p99_upper_ms')
LABELS = {'unavailable': 'Unavailable', 'stale_snapshot': 'Stale snapshot',
          'not_applicable': 'N/A', 'no_observations': 'No observations'}
PANELS = [(PROPOSER, 'Proposer', 'Build availability evidence', '#00766A'),
          (VOTER, 'Voter', 'Verify an incoming proposal', '#345BA0')]


def measurement(row, op):
    if op == PROPOSER and row['protocol'] == 'commit-moonshot':
        return 'not_applicable', {}
    timing = row.get('role_timing')
    if not timing:
        return 'unavailable', {}
    if timing['status'] == 'stale_snapshot':
        return 'stale_snapshot', {}
    stats = timing['operations'].get(op)
    return (timing['status'], stats) if stats else ('no_observations', {})


def upper_label(milliseconds):
    """A displayed upper bound must still hold after rounding to three digits."""
    value = Decimal(str(milliseconds))
    return str(value.quantize(Decimal(1).scaleb(value.adjusted()-2), rounding=ROUND_CEILING))


def tcp_fields(rows):
    """Keep historical table schemas when there are no per-trial TCP overrides."""
    fields = ('trial_vcpus',) if any('trial_vcpus' in r for r in rows) else ()
    if any('tcp_treatment' in r for r in rows):
        fields += ('tcp_treatment', 'tcp_configured_sample_ms')
    return fields


def table(rows, output):
    """Include nested subcalls separately. Replica values remain in decomposition.json."""
    identifiers = (*IDENTITY, *tcp_fields(rows))
    fields = (*identifiers, 'operation', 'status', 'replicas', 'detail_stride', 'detail_width',
              'max_snapshot_lag_us', *METRICS)
    with Path(output).open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fields)
        writer.writeheader()
        for row in rows:
            timing = row.get('role_timing') or {}
            identity = {k: row.get(k) for k in identifiers}
            lags = [w['deadline']-w['observed'] for w in timing.get('windows_us', {}).values()]
            for op in sorted({PROPOSER, VOTER, *timing.get('operations', {})}):
                status, stats = measurement(row, op)
                writer.writerow(dict(identity, operation=op, status=status, replicas=timing.get('replicas'),
                                     max_snapshot_lag_us=max(lags, default=None),
                                     **(timing.get('sampling') or {}), **stats))
    return str(output)


def draw(rows, title, stem):
    """Two aligned charts. Both series use milliseconds and the same zero baseline."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator

    protocols = list(dict.fromkeys(r['protocol'] for r in rows))
    rows = sorted(rows, key=lambda r: (protocols.index(r['protocol']), r.get('rate') or 0))
    # A Simple-IT origin combines the first certificate locally, but advances
    # its own lane with a different proof. Its voter also has a later gate.
    detail = ('lane_advance_generate', 'proposal_verify_support')
    show_detail = any(r['protocol'] == 'simpleit-mempool' and
                      measurement(r, 'lane_advance_generate')[1] for r in rows)
    rows = [(r, extra) for r in rows for extra in (False, True)
            if not extra or (show_detail and r['protocol'] == 'simpleit-mempool')]
    n = len(rows)
    ink, muted, line = '#152C45', '#455E74', '#D9E3EA'
    height = 3.12 + n*.40 + .30*show_detail
    fig = plt.figure(figsize=(13, height))
    # Keep label and operation-count columns aligned as the rate sweep grows.
    def label(x, y, text, size=9, color=muted, bold=False, align='left'):
        fig.text(x, 1-y/height, text, fontsize=size, ha=align, va='center',
                 color=color, weight='bold' if bold else 'normal')

    label(.025, .27, 'Local work per successful operation', 16, ink, True)
    label(.025, .61, title, 10)
    label(.025, 1.32, 'Protocol', 9, ink, True)
    label(.219, 1.32, 'Offered tx/s', 9, ink, True, 'right')
    sampled = False
    for i, (row, extra) in enumerate(rows):
        y = 1.73 + i*.40
        protocol = row['protocol']
        if extra:
            label(.037, y, 'Advance / support', 9, muted)
        elif row.get('tcp_treatment') or not i or rows[i-1][0]['protocol'] != protocol or rows[i-1][1]:
            name = campaign_plot.PROFILES.get(protocol, (protocol,))[0]
            if row.get('tcp_treatment'):
                name += '\n' + row['tcp_treatment']
            label(.025, y, name, 9, ink, True)
        rate = row.get('rate')
        label(.219, y, f'{rate:,}' if rate is not None else '–', align='right')
    for j, (op, name, description, color) in enumerate(PANELS):
        x = .242 + j*.38
        label(x, .99, f'{name}   /   {description}', 11, color, True)
        label(x, 1.32, 'Elapsed time (ms)', 9, ink, True)
        for off, heading in ((.234, 'Mean'), (.295, 'p95 ≤'), (.359, 'Calls')):
            label(x+off, 1.32, heading, 9, ink, True, 'right')
        series = [measurement(r, detail[j] if extra else op) for r, extra in rows]
        limit = max((max(s['p95_upper_ms'], s['mean_ms']) for _, s in series if s), default=0)
        ax = fig.add_axes([x, (height-1.53-.40*n)/height, .17, .40*n/height])
        ax.set(xlim=(0, limit*1.05 or 1), ylim=(n-.5, -.5), yticks=[])
        ax.xaxis.set_major_locator(MaxNLocator(4, min_n_ticks=2))
        ax.tick_params(length=0, labelsize=8, colors=muted)
        ax.grid(axis='x', color=line, linewidth=.7)
        if not limit:
            ax.set_xticks([])
        for spine in ax.spines.values():
            spine.set_visible(False)
        for i, (status, stats) in enumerate(series):
            y = 1.73 + i*.40
            if not stats:
                label(x+.234, y, LABELS[status], 9, muted, align='right')
                continue
            mean, upper = stats['mean_ms'], stats['p95_upper_ms']
            ax.plot([mean, upper], [i, i], lw=1.5, color=color, zorder=3)
            ax.scatter([upper], [i], marker='|', s=105, linewidths=1.6, color=color, zorder=4)
            ax.scatter([mean], [i], s=34, color=color, zorder=5, clip_on=False)
            label(x+.234, y, f'{mean:.3g}', 9, color, True, 'right')
            label(x+.295, y, upper_label(upper), 9, ink, align='right')
            suffix = '*' if status == 'sampled' else ''
            sampled |= bool(suffix)
            label(x+.359, y, f"{stats['count']:,}{suffix}", 9, align='right')
    if show_detail:
        label(.025, height-1.21, 'Simple-IT builds the first certificate but retains the later n−f proof. '
              '“Advance / support” shows that proof and the separate vote-support check.', 9)
    label(.025, height-.91, 'Dots show operation-weighted means. Ticks show histogram upper bounds for p95. '
          'Counts include work during drain and exclude self-checks.', 9)
    label(.025, height-.60, 'Proposers build certificates after quorum. Delugi constructs a descriptor and witness. '
          'Moonshot carries transactions inline and has no separate certificate.', 9)
    label(.025, height-.29, 'These local spans can overlap transaction stages. Do not add them to end-to-end latency.'
          + ('    * Sampled rounds only.' if sampled else ''), 9)
    files = []
    try:
        for ext in ('.pdf', '.png'):
            dest = Path(stem).with_suffix(ext)
            fig.savefig(dest, dpi=160, bbox_inches='tight', pad_inches=.15)
            files.append(str(dest))
    finally:
        plt.close(fig)
    return files
