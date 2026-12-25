"""Generate and resolve a paired CPU schedule offline. No provider calls."""
import argparse
import copy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench.config import parameters
import campaign_adapters
import compact_campaign


PAIRS = (
    ('raptr', 20_000, (4, 8)),
    ('simpleit-mempool', 20_000, (8, 4)),
    ('autobahn', 50_000, (4, 8)),
    ('raptr', 50_000, (8, 4)),
)


def profile(base, pairs=2):
    compact_campaign.integer(pairs, 1, len(PAIRS), 'pairs')
    params = copy.deepcopy(base)
    bench, node = params['bench'], params['node']
    if (bench['nodes'] != [31] or bench['duration'] != 30 or bench['drain'] != 5
            or bench['cases'] != ['healthy'] or bench['runs'] != 1 or bench['faults'] != 0
            or 'schedule' in bench or 'refinement' in bench):
        raise ValueError('start with an unscheduled 31-node healthy profile with one 30s run')
    chosen = PAIRS[:pairs]
    bench.update(protocols=list(dict.fromkeys(p for p, _, _ in chosen)),
                 rate=sorted({rate for _, rate, _ in chosen}),
                 schedule=[dict(protocol=p, rate=rate, trial_vcpus=n)
                           for p, rate, order in chosen for n in order])
    node.update(host_vcpus=8, tcp_window=dict(retain_after_idle=True, sample_ms=100))
    options = node['protocol_options'] = {p: node['protocol_options'][p] for p in bench['protocols']}
    raptr = options['raptr']
    raptr.setdefault('latency_trace', dict(max_events=250000))
    raptr.setdefault('quorum_store', {})['batch_generation_poll_interval_ms'] = 150
    raptr.setdefault('network_pipeline', {}).update(split_streams=True, parallel_verification=True)
    if 'simpleit-mempool' in options:
        options['simpleit-mempool'].update(threshold_signatures=True, threshold_lanes_only=True,
                                           use_fast_path=False)
    if 'autobahn' in options:
        options['autobahn'].update(threshold_signatures=True, use_fast_path=False)
    return params


def default_profile():
    # Use the warmed template where supported. Never substitute a cold run
    # for a requested warmup. The entire resolved workload is hash-bound.
    path = ROOT/'benchmark/parameters.monitored-n31-8vcpu.example.json'
    if not path.is_file():
        path = ROOT/'benchmark/parameters.monitored-n31.example.json'
    return profile(json.loads(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--pairs', type=int, default=2, choices=range(1, 5))
    parser.add_argument('--paper-repository', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    params = profile(json.loads(args.base.read_bytes()), args.pairs)
    if args.paper_repository:
        params['specification']['paper_repository'] = str(args.paper_repository.resolve())
    plan = compact_campaign.create_plan(parameters(params))
    resolved = campaign_adapters.resolve_plan(plan)
    with args.output.open('x') as stream:
        json.dump(params, stream, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps(dict(trials=len(resolved), duration=plan['config']['duration'],
                          plan_sha256=plan['plan_sha256'], output=str(args.output))))


if __name__ == '__main__':
    main()
