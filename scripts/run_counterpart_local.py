#!/usr/bin/env python3
"""Run one local profile through the shared campaign adapter and save its effective controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

import campaign_adapters
import experiment_retention
import sweep_results
import trial_storage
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


def save_verified(profile, output):
    """Reduce the cell while its cohort database is still present."""
    trial = output/'trial'
    report = output/'result.json'
    if trial.resolve() != trial or report.is_symlink():
        raise ValueError('expected an unlinked local trial and aggregate path')
    result = sweep_results.local_result(profile, trial)
    if result['status'] not in sweep_results.SUCCESS:
        raise ValueError('local trial did not produce a verified result')
    if report.exists():
        # A resumed matrix may have saved the aggregate just before an interrupted
        # index update. Do not overwrite a conflicting prior result.
        digest = hashlib.sha256(report.read_bytes()).hexdigest()
        if trial_storage.read(report, digest) != json.loads(json.dumps(result, allow_nan=False)):
            raise ValueError('saved local trial differs from verified evidence')
    else:
        trial_storage.write_result(report, result)
        digest = hashlib.sha256(report.read_bytes()).hexdigest()
    return dict(report=report, sha256=digest)


def retain_verified(profile, output):
    experiment_retention.finish(output, **save_verified(profile, output))


def run(config, profile, case, nodes, rate, receipt, output):
    output = Path(output).resolve()
    execute(prepare(config, profile, case, nodes, rate, receipt, output), output)
    retain_verified(profile, output)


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
