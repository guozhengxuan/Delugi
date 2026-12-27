"""Write and validate one stand-alone 8-vCPU treatment. No provider calls."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))

from bench.config import parameters
import campaign_adapters
import compact_campaign


SERIES = ('headline', 'diagnostics', 'simpleit-mempool-threshold',
          'autobahn-slow', 'raptr-50ms', 'commit-moonshot-shared')


def profile(nodes, series, paper=None):
    if nodes not in (31, 50) or series not in SERIES:
        raise ValueError('unrecognized committee or treatment')
    path = ROOT / f'benchmark/parameters.monitored-n{nodes}-8vcpu.example.json'
    params = json.loads(path.read_text())
    if paper:
        params['specification']['paper_repository'] = str(Path(paper).resolve())
    options = params['node']['protocol_options']
    protocol = None
    if series == 'diagnostics':
        options['delugi']['causal_trace'] = dict(detail_stride=1, max_events=250000)
        options['raptr']['latency_trace'] = dict(max_events=250000)
    elif series == 'simpleit-mempool-threshold':
        protocol = 'simpleit-mempool'
        options[protocol].update(threshold_signatures=True, threshold_lanes_only=True)
    elif series == 'autobahn-slow':
        protocol = 'autobahn'
        options[protocol]['use_fast_path'] = False
    elif series == 'raptr-50ms':
        protocol = 'raptr'
        options[protocol]['quorum_store']['batch_generation_poll_interval_ms'] = 50
    elif series == 'commit-moonshot-shared':
        protocol = 'commit-moonshot'
        options[protocol]['dissemination'] = 'shared'
    if protocol:
        params['bench']['protocols'] = [protocol]
        params['node']['protocol_options'] = {protocol: options[protocol]}
    return params


def resolve(params):
    plan = compact_campaign.create_plan(parameters(params))
    return plan, campaign_adapters.resolve_plan(plan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nodes', type=int, choices=(31, 50), required=True)
    parser.add_argument('--series', choices=SERIES, required=True)
    parser.add_argument('--paper-repository', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    params = profile(args.nodes, args.series, args.paper_repository)
    plan, rows = resolve(params)
    with args.output.open('x') as file:
        json.dump(params, file, indent=2)
        file.write('\n')
    print(json.dumps(dict(series=args.series, plan_sha256=plan['plan_sha256'], trials=len(rows))))


if __name__ == '__main__':
    main()
