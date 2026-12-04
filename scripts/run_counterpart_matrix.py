#!/usr/bin/env python3
"""Run local source-built protocol profiles under one finite-workload configuration."""
import argparse
import json
import subprocess
from pathlib import Path

from counterpart_artifacts import digest
from counterpart_node import resolve_receipt
from run_counterpart_local import prepare, execute


def plan(config, manifest, output, cases, additional):
    profiles = config['protocols']
    if any(profile not in profiles for profile, _ in additional):
        raise ValueError('an additional case names a profile outside the campaign')
    if not cases or len(set(cases)) != len(cases):
        raise ValueError('select distinct cases for the campaign')
    # Validate every receipt, protocol option, and fault before launching the first cell.
    receipts = {profile: resolve_receipt(manifest, profile) for profile in profiles}
    cells = []
    for n in config['committees']:
        for rate in config['total_honest_input_tps']:
            for repeat in range(1, config['repeats'] + 1):
                for profile in profiles:
                    selected = [*cases, *(case for p, case in additional if p == profile)]
                    if len(selected) != len(set(selected)):
                        raise ValueError(f'duplicate case for {profile}')
                    for case in selected:
                        name = f'{profile}-{case}-n{n}-r{rate}-{repeat}'
                        resolved = prepare(config, profile, case, n, rate, receipts[profile], output / name)
                        cells.append((name, resolved))
    return cells


def run(config_path, manifest, output, cases, additional):
    config_path, manifest = config_path.resolve(strict=True), manifest.resolve(strict=True)
    output = output.resolve()
    cells = plan(json.loads(config_path.read_bytes()), manifest, output, cases, additional)
    output.mkdir(parents=True, exist_ok=False)
    record = {'schema': 1, 'config_sha256': digest(config_path), 'manifest_sha256': digest(manifest),
              'network': 'unshaped loopback', 'trials': {name: 'pending' for name, _ in cells}}
    index = output / 'index.json'

    def save():
        temporary = index.with_suffix('.tmp')
        temporary.write_text(json.dumps(record, indent=2) + '\n')
        temporary.replace(index)

    save()
    for name, resolved in cells:
        record['trials'][name] = 'running'
        save()
        try:
            execute(resolved, output / name)
        except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
            record['trials'][name] = 'interrupted-or-failed'
            save()
            raise
        record['trials'][name] = 'finished'
        save()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--case', action='append', help='common case (default: healthy); repeatable')
    parser.add_argument('--extra-case', nargs=2, metavar=('PROFILE', 'CASE'), action='append', default=[])
    parser.add_argument('--unshaped-loopback', required=True, action='store_true')
    args = parser.parse_args()
    run(args.config, args.manifest, args.output, args.case or ['healthy'], args.extra_case)
