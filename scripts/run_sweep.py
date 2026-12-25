#!/usr/bin/env python3
"""Plan a shared campaign or run local trials on direct or delayed loopback."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench.config import parameters, read
import campaign_adapters
import campaign_execute
import compact_campaign
import counterpart_node
import run_counterpart_local
import sweep_results


def plan_for(value):
    config = parameters(value) if 'bench' in value else value
    plan = compact_campaign.create_plan(config)
    campaign_adapters.resolve_plan(plan)
    return plan


def describe(plan):
    return {'plan_sha256': plan['plan_sha256'], 'initial_trials': plan['trial_count'],
            'maximum_trials': plan.get('maximum_trial_count', plan['trial_count']),
            'rates': plan['config']['total_honest_input_tps'], 'protocols': plan['config']['protocols'],
            'nodes': plan['config']['committees'], 'refinement': plan['config'].get('refinement'),
            **{k: plan['config'][k] for k in ('tcp_window','schedule') if k in plan['config']},
            'no_cloud_calls': True}


class Local:
    def __init__(self, authorization, root):
        self.receipts = authorization['receipts']
        self.uniform = authorization['kind'] == 'uniform-loopback-v1'

    def local_network(self, config):
        return run_counterpart_local.local_network(config, self.uniform)

    def acquire(self, nodes):
        return None

    def release(self, nodes):
        return {'status': 'local', 'network': 'uniform loopback' if self.uniform else 'unshaped loopback'}

    def remaining(self, nodes):
        return float('inf')

    def publish(self, nodes, protocol):
        return self.receipts[protocol]

    def run(self, resolved, output):
        profile = resolved['protocol']
        receipt = self.receipts[profile]
        if campaign_execute.file_binding(receipt['path']) != receipt:
            raise ValueError('local receipt changed after planning')
        value = run_counterpart_local.prepare(
            resolved['requested'], profile, resolved['case'], resolved['nodes'],
            resolved['effective']['total_honest_input_tps'], receipt['path'], output, uniform=self.uniform)
        if value['effective'] != resolved['effective'] or value['allocation'] != resolved['allocation']:
            raise ValueError('local runner controls differ from the declared trial')
        tcp = run_counterpart_local.execute(value, output)
        result = sweep_results.local_result(profile, output / 'trial')
        if 'tcp_window' in resolved['effective']:
            result['tcp_window'] = tcp
        if self.uniform:
            result['uniform_proxy'] = proxy_evidence(output/'trial/proxy.json', resolved)
        return result


def proxy_evidence(path, resolved):
    import uniform_replay
    effective = resolved['effective']
    network = effective['network']
    report = read(path)
    n = resolved['nodes']
    if (report['delay_matrix_ms'] != uniform_replay.matrix(n, network['added_one_way_delay_ms'])
            or report['source_egress_mbps'] != network['validator_egress_mbps']):
        raise ValueError('observed proxy settings differ from the requested uniform links')
    active = sorted(set(range(n)) - set(effective['faulty_identities']))
    return dict(uniform_replay.validate(report, active), schema=1, report_sha256=campaign_execute.prep.sha(path))


def local(plan, manifest, output, *, uniform=False):
    # Resolve all CLI combinations before starting any measured work.
    for cell in campaign_adapters.resolve_plan(plan):
        roles = ({'binary':'node','build_receipt':'receipt'} if cell['protocol'] in ('delugi','raptr')
                 else {'source_build_receipt':'receipt'})
        campaign_adapters.local_command(cell, roles, output, seconds=cell['effective']['duration']['measure_s'],
                                        drain=cell['effective']['duration']['drain_s'], uniform=uniform)
    receipts = {p: campaign_execute.file_binding(counterpart_node.resolve_receipt(manifest, p))
                for p in plan['config']['protocols']}
    auth = {'kind': 'uniform-loopback-v1' if uniform else 'unshaped-loopback-v1',
            'manifest': campaign_execute.file_binding(manifest),
            'receipts': receipts, 'controller': {str(p.relative_to(ROOT)): campaign_execute.prep.sha(p)
                for p in (ROOT / 'scripts').rglob('*.py')}}
    if uniform:
        auth['controller']['scripts/raptr_loopback_routes.c'] = campaign_execute.prep.sha(ROOT/'scripts/raptr_loopback_routes.c')
    state = campaign_execute.execute(plan, auth, output, backend_factory=Local,
                                     validate=lambda plan, a: a['receipts'])
    return {'status': state['status'], 'output': str(Path(output).resolve()),
            'network': 'uniform loopback' if uniform else 'unshaped loopback',
            'error': state.get('error'), 'runs': len(state['rows']),
            'refinements': state['refinements'], 'reports': state.get('reports'), 'plots': state.get('plots')}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--params', type=Path, required=True, help='Fabric parameters or compact campaign JSON')
    p.add_argument('--manifest', type=Path, help='verified unified-build.json')
    p.add_argument('--output', type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--unshaped-loopback', action='store_true', help='execute sequential diagnostic trials')
    mode.add_argument('--uniform-loopback', action='store_true',
                      help='emulate configured per-direction delay and per-sender bandwidth on four local validators')
    args = p.parse_args()
    plan = plan_for(read(args.params))
    if not (args.unshaped_loopback or args.uniform_loopback):
        if args.manifest or args.output:
            p.error('local execution requires --unshaped-loopback or --uniform-loopback')
        result = describe(plan)
    else:
        if not args.manifest or not args.output:
            p.error('choose --manifest and --output for local execution')
        result = local(plan, args.manifest, args.output, uniform=args.uniform_loopback)
    print(json.dumps(result, indent=2))
    return int(result.get('status') in ('failed', 'interrupted'))


if __name__ == '__main__':
    raise SystemExit(main())
