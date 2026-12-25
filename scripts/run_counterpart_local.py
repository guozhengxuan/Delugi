#!/usr/bin/env python3
"""Run one local profile through the shared campaign adapter and save its effective controls."""
import argparse
import json
import os
from pathlib import Path
import subprocess

import campaign_adapters
from counterpart_artifacts import verify_receipt


def local_network(config, uniform):
    if uniform:
        return dict(config['network'], topology='uniform-loopback',
                    source='source-specific TCP streams with one egress clock per validator')
    return {'topology':'loopback', 'added_one_way_delay_ms':0, 'validator_egress_mbps':None,
            'source':'explicit unshaped local qualification override'}


def prepare(config, profile, case, nodes, rate, receipt, output, *, uniform=False):
    output = Path(output).resolve()
    artifact = Path(receipt).resolve(strict=True)
    resolved = campaign_adapters.resolve(config, profile, nodes, rate, case, local_ports=True)
    measurement = config['duration']
    if profile in ('delugi', 'raptr'):
        binaries, _ = verify_receipt(artifact, profile)
        selected = {'binary': str(binaries['node']), 'build_receipt': str(artifact)}
    else:
        selected = {'source_build_receipt': str(artifact)}
    command = campaign_adapters.local_command(
        resolved, selected, output/'trial',
        nodes=nodes, rate=rate, seconds=measurement['measure_s'], drain=measurement['drain_s'], uniform=uniform)
    resolved['effective']['network'] = local_network(config, uniform)
    resolved['command'] = command
    return resolved


def execute(resolved, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    # The explicit loopback override applies to the child as well as the receipt.
    env = dict(os.environ)
    for key in ('DELUGI_SHAPER_CONTROL', 'DELUGI_SHAPER_TOKEN_FILE', 'DELUGI_NETWORK_DELAY_MS'):
        env.pop(key, None)
    (output/'resolved.json').write_text(json.dumps(resolved,indent=2)+'\n')
    with (output/'controller.log').open('xb') as log:
        def run():
            subprocess.run(resolved['command'], stdout=log, stderr=subprocess.STDOUT, check=True, env=env)
        if 'tcp_window' not in resolved.get('effective', {}):
            return run()
        import tcp_window
        _, report = tcp_window.observe(resolved['effective']['tcp_window'], None, run)
        (output/'tcp-window.json').write_text(json.dumps(report) + '\n')
        return report


def run(config, profile, case, nodes, rate, receipt, output):
    execute(prepare(config, profile, case, nodes, rate, receipt, output), output)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', type=Path, required=True)
    p.add_argument('--protocol', required=True)
    p.add_argument('--case', default='healthy')
    p.add_argument('--nodes', type=int, required=True)
    p.add_argument('--rate', type=int, required=True)
    p.add_argument('--source-build-receipt', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--unshaped-loopback', action='store_true', required=True,
                   help='record zero injected delay and uncapped loopback in effective controls')
    a = p.parse_args()
    run(json.loads(a.config.read_bytes()), a.protocol, a.case, a.nodes, a.rate,
        a.source_build_receipt, a.output)
