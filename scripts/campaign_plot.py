"""Plot measurement-window throughput and origin-local latency by offered load."""
from __future__ import annotations
import argparse
import json
import math
import os
from pathlib import Path

import sweep_results as results


# Stable colors and symbols, even when only a subset of profiles ran.
PROFILES = {
    'delugi': ('Delugi', 'D', '#00776B', 'o'),
    'raptr': ('Raptr', 'R', '#7035A0', 's'),
    'simpleit-mempool': ('Simple-IT Mempool', 'SM', '#0072B2', '^'),
    'simpleit-dispersed': ('Simple-IT Dispersed', 'SD', '#C8540C', 'v'),
    'autobahn': ('Autobahn', 'A', '#263C5C', 'D'),
    'autobahn-blips': ('Autobahn BLIP', 'AB', '#BE3E85', 'P'),
    'mysticeti-c': ('Mysticeti-C', 'MC', '#66911D', 'X'),
    'commit-moonshot': ('Commit Moonshot', 'CM', '#B77A00', 'h'),
}


def _profile(series):
    protocol, tcp, sample = series[:3]
    label, short, color, marker = PROFILES.get(protocol, (protocol, protocol[:4], '#444444', 'o'))
    if len(series) >= 6:
        label = series[5]
    if len(series) >= 4 and series[3]:
        cpus = series[3]
        if cpus == 8:
            from matplotlib.colors import to_rgb
            color = tuple(.65 * channel for channel in to_rgb(color))
            marker = '*'
        return f'{label} ({cpus} vCPU)', f'{short}-{cpus}', color, marker
    if tcp:
        label += f' ({tcp}, {sample} ms)' if sample else f' ({tcp}, unsampled)'
        short += {'TCP decay': '−', 'TCP retain': '+', 'TCP inherit': '='}[tcp]
        if tcp == 'TCP retain':
            from matplotlib.colors import to_rgb
            color = tuple(.62 * channel for channel in to_rgb(color))
            marker = '*'
    return label, short, color, marker


def _signature_label(protocol, rows):
    observed = [r for r in rows if r['protocol']==protocol and r['status'] in results.SUCCESS]
    if protocol == 'delugi':
        compact = {r.get('compact_vote', False) for r in observed}
        if len(compact) > 1:
            raise ValueError('cannot draw one Delugi curve across different VOTE profiles')
        modes = {r.get('proposal_compression', 'off') for r in observed}
        if len(modes) > 1:
            raise ValueError('cannot draw one Delugi curve across different proposal encodings')
        mode = next(iter(modes), 'off')
        labels = (['compact VOTE'] if True in compact else []) + ([mode] if mode != 'off' else [])
        return f" ({', '.join(labels)}, experimental)" if labels else ''
    if protocol == 'commit-moonshot':
        modes = {r.get('dissemination', 'unspecified') for r in observed}
        if len(modes) > 1:
            raise ValueError('cannot draw one Moonshot curve across dissemination profiles')
        return ' (' + next(iter(modes)) + ')' if modes else ''
    if protocol == 'raptr' and observed and 'qs_poll_ms' in observed[0]:
        return f" (QS {observed[0]['qs_poll_ms']} ms)"
    if protocol == 'simpleit-mempool':
        modes = {(r.get('signature_mode','native'),r.get('threshold_lanes_only',False)) for r in observed}
        if len(modes)>1:
            raise ValueError('cannot draw one Simple-IT curve across different signature scopes')
        mode, lanes = next(iter(modes), ('native',False))
        if mode == 'simpleit-mempool-author-v1':
            return ' (author-collected lane BLS)'
        return ' (signature-free, mTLS)' if mode=='native' else (' (lane BLS)' if lanes else ' (lane and ordering BLS)')
    if protocol not in ('autobahn', 'autobahn-blips'):
        return ''
    from baselines import autobahn_threshold as auth
    fast = {r.get('use_fast_path',True) for r in observed}
    if len(fast)>1:
        raise ValueError('cannot draw one Autobahn curve across different fast-path settings')
    modes = {r.get('signature_mode', 'ed25519') for r in observed}
    if len(modes) > 1:
        raise ValueError('cannot draw one Autobahn curve across different signature modes')
    mode = next(iter(modes), 'ed25519')
    return {'ed25519': '', auth.COMPACT_MODE: ' (compact BLS)',
            auth.LEGACY_DUAL_MODE: ' + threshold BLS'}[mode] + (' (fast path off)' if fast=={False} else ' (fast path on)')


def _scale(groups, endpoint, scale):
    values = [g[endpoint + '_' + q + suffix]
              for g in groups for q in results.QUANTILES
              for suffix in ('_ms_min', '_ms_max', '_lower_bound_ms')
              if g[endpoint + '_' + q + suffix] is not None]
    if scale == 'auto':
        return 'log' if values and min(values) > 0 and max(values) / min(values) >= 20 else 'linear'
    if scale == 'log' and values and min(values) <= 0:
        raise ValueError('logarithmic latency requires positive observations and lower bounds')
    return scale


def _traces(ax, groups, field, protocols, single, multiplier, *, achieved=False):
    """Keep the full x-grid. Missing estimates break a line instead of skipping a load."""
    available = False
    for position, protocol in enumerate(protocols):
        _, _, color, marker = _profile(protocol)
        series = sorted((g for g in groups if results.series_key(g) == protocol), key=lambda g: g['rate'])
        if not series:
            continue
        x = [position if single else g['rate'] for g in series]
        if achieved:
            x = [g['goodput_tps'] if g['goodput_tps'] is not None else math.nan for g in series]
        y = [g[field] * multiplier if g[field] is not None else math.nan for g in series]
        ax.plot(x, y, color=color, linewidth=1.3, alpha=.85)
        for a, b, group in zip(x, y, series):
            if math.isnan(a):
                continue
            if math.isnan(b):
                bound = group.get(field.removesuffix('_ms') + '_lower_bound_ms')
                if bound is not None:
                    available = True
                    ax.plot(a, bound * multiplier, color=color, marker=r'$\uparrow$', ms=11, zorder=5)
                continue
            available = True
            lo, hi = group[field + '_min'] * multiplier, group[field + '_max'] * multiplier
            if lo < hi:
                ax.errorbar(a, b, yerr=[[b - lo], [hi - b]], fmt='none',
                            color=color, lw=.85, capsize=2, alpha=.85)
            hollow = group['partial_cohorts'] or group['measured_trials'] < group['trials']
            # The two treatments often tie at full admission or completion.
            # Draw the larger star behind the other mark so both remain visible.
            ax.plot(a, b, color=color, marker=marker, ms=10 if marker == '*' else 5, markeredgewidth=1,
                    markerfacecolor='white' if hollow else color, zorder=3 if marker == '*' else 4)
    return available


def _panel(ax, groups, field, protocols, scale, *, achieved=False):
    from matplotlib.ticker import FuncFormatter, LogLocator, NullFormatter
    rates = sorted({g['rate'] for g in groups})
    single = len(rates) == 1
    factor = 100 if field == 'completion_fraction' else 1
    def numeric(value, _):
        return f'{value/1000:g}k' if value >= 1000 else f'{value:g}'

    if achieved:
        from matplotlib.ticker import MaxNLocator
        ax.set_xlabel('Verified output (tx/s)')
        ax.xaxis.set_major_locator(MaxNLocator(nbins=5))
        ax.xaxis.set_major_formatter(FuncFormatter(numeric))
    elif single:
        ax.set_xticks(range(len(protocols)), [_profile(p)[1] for p in protocols])
        ax.set_xlim(-.6, len(protocols) - .4)
        ax.set_xlabel(f'{rates[0]:,} tx/s offered')
    elif rates:
        log = rates[0] > 0 and rates[-1] / rates[0] >= 20
        if log:
            ax.set_xscale('log')
            ax.xaxis.set_minor_formatter(NullFormatter())
        # Supplemental rates may be arbitrarily close. Label a spaced subset
        # of the actual observations, always retaining both endpoints.
        transform, inverse = (math.log, math.exp) if log else (float, float)
        left, right = transform(rates[0]), transform(rates[-1])
        width = right - left
        ticks = [rates[0]]
        for rate in rates[1:-1]:
            if min(transform(rate) - transform(ticks[-1]), right - transform(rate)) >= .22*width:
                ticks.append(rate)
        ax.set_xticks([*ticks, rates[-1]])
        ax.set_xlim(inverse(left - .05*width), inverse(right + .05*width))
        ax.xaxis.set_major_formatter(FuncFormatter(numeric))
        ax.set_xlabel('Offered load (tx/s)')
    if field in ('goodput_tps', 'admission_tps') and rates:
        if single:
            ax.axhline(rates[0], color='#9CA9B1', ls='--', lw=1)
        else:
            ax.plot(rates, rates, color='#9CA9B1', ls='--', lw=1)
    available = _traces(ax, groups, field, protocols, single, factor, achieved=achieved)
    if achieved and available:
        ax.set_xlim(left=0)
    if not available:
        ax.text(.5, .5, 'No measurement', transform=ax.transAxes, ha='center', color='#637387',
                bbox={'facecolor': 'white', 'edgecolor': 'none'})
        ax.set_yticks([])
        if not rates:
            ax.set_xticks([])
    elif field == 'completion_fraction':
        ax.set_ylim(-2, 103)
    elif scale == 'log' and field.startswith(('admission_p', 'end_to_end_p')):
        ax.set_yscale('log')
        ax.yaxis.set_major_locator(LogLocator(base=10, subs=(1, 3)))
        ax.yaxis.set_major_formatter(FuncFormatter(numeric))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.margins(y=.13)
    else:
        ax.margins(y=.1)
        ax.set_ylim(bottom=0)
        ax.yaxis.set_major_formatter(FuncFormatter(numeric))
    ax.grid(axis='y', color='#DBE2E7', lw=.65)
    ax.set_axisbelow(True)
    ax.tick_params(axis='both', which='both', length=0, pad=5)
    ax.spines[['top', 'right', 'left']].set_visible(False)
    ax.spines['bottom'].set_color('#ADB7C2')


def _caption(rows):
    measured = [r for r in rows if r['status'] in results.SUCCESS and r.get('goodput_tps') is not None]
    partial = [r for r in measured if r.get('scheduled') is not None and r.get('completed') is not None
               and r['scheduled'] > r['completed']]
    text = f'{len(measured)}/{len(rows)} trials measured'
    if partial:
        planned = sum(r['scheduled'] for r in partial)
        pending = planned - sum(r['completed'] for r in partial)
        text += f'   ·   {len(partial)} incomplete trials with {pending:,}/{planned:,} unfinished at collection'
    missed = sum(r['status'] == 'not_run' for r in rows)
    if len(rows) > len(measured):
        text += f'   ·   {missed} unrun, {len(rows)-len(measured)-missed} failed or missing measurements'
    return text


def _figure(plt, rows, groups, panels, title, note, scale, *, achieved=False):
    from matplotlib.lines import Line2D
    protocols = sorted({results.series_key(g) for g in groups},
                       key=lambda p: (list(PROFILES).index(p[0]) if p[0] in PROFILES else len(PROFILES), p))
    cases = sorted({g['case'] for g in groups}, key=lambda case: (case != 'healthy', case))
    height = 2.65 * len(cases) + 2.25
    fig, axes = plt.subplots(len(cases), len(panels), figsize=(13.2, height), squeeze=False)
    fig.subplots_adjust(left=.095, right=.98, top=1-1.25/height, bottom=.98/height, wspace=.3, hspace=.53)
    fig.text(.022, 1-.24/height, title, fontsize=14, weight='bold', va='center')
    handles = []
    single = any(len({g['rate'] for g in groups if g['case'] == case and g['rate'] is not None}) == 1
                 for case in cases)
    for p in protocols:
        label, short, color, marker = _profile(p)
        if p[0] in ('delugi', 'raptr'):
            label += _signature_label(p[0], [r for r in rows if results.series_key(r) == p])
        handles.append(Line2D([], [], color=color, marker=marker, ms=10 if marker == '*' else 5, lw=1.3,
                              label=f'{label} ({short})' if single else label))
    fig.legend(handles=handles, loc='center left', bbox_to_anchor=(.013, 1-.63/height),
               ncol=min(len(protocols), 3), frameon=False, handlelength=1.45, columnspacing=1.25, fontsize=8.6)
    for axs, case in zip(axes, cases):
        selected = [g for g in groups if g['case'] == case and g['rate'] is not None]
        label = case.replace('-', '\n').capitalize()
        axs[0].text(-.38 * len(panels) / 4, .5, label, transform=axs[0].transAxes, ha='left', va='center',
                    weight='bold', fontsize=9.5)
        for ax, (field, heading) in zip(axs, panels):
            ax.set_title(heading, loc='left', fontsize=10, pad=9, weight='bold')
            _panel(ax, selected, field, protocols, scale, achieved=achieved)
    guide = 'Lines follow rising offered load.' if achieved else 'Dashed lines mark offered load.'
    fig.text(.022, .41/height, 'Median across measured repeats with min–max whiskers. Hollow points flag '
             'incomplete cohorts or missing trials. ' + guide + '  ' + note,
             fontsize=8.15, color='#435568')
    fig.text(.022, .16/height, _caption(rows), fontsize=8.5, color='#435568')
    return fig


def render(state, directory, *, endpoint='admission', scale='auto', formats=('pdf', 'png'),
           stem=None):
    if endpoint not in results.ENDPOINTS:
        raise ValueError('unknown latency endpoint')
    if stem is None:
        stem = 'latency-goodput' if endpoint == 'admission' else 'latency-goodput-' + endpoint
    if scale not in ('auto', 'linear', 'log'):
        raise ValueError('scale must be auto, linear or log')
    if isinstance(state, (str, Path)):
        state = json.loads(Path(state).read_text())
    rows = results.trial_rows(state)
    if not rows:
        return {'status': 'no_data', 'files': []}
    groups = results.grouped(rows)
    # Plot actual window outputs, including earlier submissions completed
    # inside the measured window. Latency stays on the measured cohort.
    for g in groups:
        if g.get('warmup_s') and g['measured_trials']:
            if g.get('window_all_origin_tps') is None:
                raise ValueError('missing warmup carry-in for window throughput')
            for suffix in ('', '_min', '_max'):
                g['goodput_tps' + suffix] = g['window_all_origin_tps' + suffix]
    scale = _scale(groups, endpoint, scale)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault('MPLCONFIGDIR', str(directory / '.plot-cache'))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    start = 'Admission' if endpoint == 'admission' else 'Scheduled arrival'
    figures = [
        ('performance', f'{start} to verified origin output',
         [('goodput_tps', 'Window output (tx/s)')] +
         [(endpoint + '_' + q + '_ms', f'{q} latency (ms)') for q in results.QUANTILES],
         'Arrows mark censoring. Output includes carry-in. Latencies include drain and exclude warmup.'),
        ('coverage', 'Admission, completion and network activity',
         [('admission_tps', 'Window admission (tx/s)'), ('completion_fraction', 'Complete by drain (%)'),
          ('traffic_mbps_per_replica', 'Writes per validator (Mbit/s)'),
          ('max_origin_output_gap_ms', 'Longest origin gap (ms)')],
         'Gaps include window edges. Traffic boundaries vary by service.'),
        ('latency-throughput', f'{start} latency by achieved throughput',
         [(endpoint + '_' + q + '_ms', f'{q} latency (ms)') for q in results.QUANTILES],
         'Arrows mark censored lower bounds.')]
    files = []
    with plt.rc_context({'font.size': 9, 'text.color': '#162D42', 'axes.labelcolor': '#435568',
                         'xtick.color': '#435568', 'ytick.color': '#435568', 'pdf.fonttype': 42}):
        for nodes in sorted({r['nodes'] for r in rows}):
            committee = [g for g in groups if g['nodes'] == nodes]
            selected = [r for r in rows if r['nodes'] == nodes]
            for name, title, panels, note in figures:
                if state.get('synthetic'):
                    title = 'SYNTHETIC DATA   ·   ' + title
                if state.get('source')=='unshaped-loopback-v1' or 'loopback' in state.get('parameters',{}).get('network_modes',[]):
                    title += '   ·   Unshaped loopback'
                if state.get('source')=='uniform-loopback-v1' or 'uniform-loopback' in state.get('parameters',{}).get('network_modes',[]):
                    title += '   ·   Uniform local links'
                fig = _figure(plt, selected, committee, panels, f'{title}   ·   n = {nodes}', note, scale,
                              achieved=name=='latency-throughput')
                try:
                    for ext in formats:
                        path = directory / f'{stem}-n{nodes}-{name}.{ext}'
                        fig.savefig(path, dpi=180, bbox_inches='tight')
                        files.append(str(path))
                finally:
                    plt.close(fig)
    return {'status': 'rendered', 'files': files, 'endpoint': endpoint, 'scale': scale,
            'rate_points': len({r['rate'] for r in rows if r['rate'] is not None}),
            'scope': 'Per committee and fault case. Repeat medians and ranges by offered rate. '
                     'No pooling or extrapolation. See summary.csv for unavailable observations.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('state', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--endpoint', choices=results.ENDPOINTS, default='admission')
    parser.add_argument('--scale', choices=('auto', 'linear', 'log'), default='auto')
    args = parser.parse_args()
    print(json.dumps(render(args.state, args.output, endpoint=args.endpoint, scale=args.scale), indent=2))
