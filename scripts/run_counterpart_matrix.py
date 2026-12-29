#!/usr/bin/env python3
"""Run local source-built protocol profiles under one finite-workload configuration."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from counterpart_artifacts import digest
from counterpart_node import resolve_receipt
import experiment_retention
from run_counterpart_local import prepare, execute, save_verified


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


def resume_after_reduction(initial, cells, output):
    """Continue an interrupted matrix after offline verification of a retained Moonshot cell."""
    index = output / 'index.json'
    original = index.read_bytes()
    record = json.loads(original)
    if any(record.get(key) != initial[key] for key in ('schema', 'config_sha256', 'manifest_sha256', 'network')):
        raise ValueError('continue with the original verified configuration and bundle manifest')
    if list(record['trials']) != list(initial['trials']):
        raise ValueError('selected cells differ from the saved matrix')
    recovered = {}
    for name, resolved in cells:
        cell = output / name
        status = record['trials'][name]
        if status == 'pending':
            if cell.exists():
                raise ValueError(f'pending cell already has output: {name}')
            continue
        if json.loads((cell/'resolved.json').read_bytes()) != json.loads(json.dumps(resolved)):
            raise ValueError(f'effective configuration changed for {name}')
        trial = cell/'trial'
        outcome = trial/'manifest.json'
        native = json.loads(outcome.read_bytes())
        expect_status = 'verified' if resolved['protocol'] == 'commit-moonshot' else 'completed'
        if native.get('status') != expect_status:
            raise ValueError(f'cell still needs verification: {name}')
        if status == 'finished':
            continue
        if status != 'interrupted-or-failed' or resolved['protocol'] != 'commit-moonshot':
            raise ValueError(f'unsupported continuation state for {name}')
        original_failure = trial/'manifest.failed-before-offline-reduction.json'
        previous = json.loads(original_failure.read_bytes())
        if (previous.get('status') != 'failed' or previous.get('run_id') != native['run_id'] or
                native.get('offline_reduction', {}).get('original_manifest_sha256') != digest(original_failure) or
                native['archive_sha256'] != digest(trial/'public-archive-index.json') or
                native['configuration_sha256'] != digest(trial/'public-config.json')):
            raise ValueError(f'offline verification did not bind original run and failure for {name}')
        recovered[name] = digest(outcome)
    if not recovered:
        raise ValueError('expected an interrupted cell with newly verified offline reduction')
    backup = output/'index.before-continuation.json'
    try:
        with backup.open('xb') as saved:
            saved.write(original)
    except FileExistsError:
        if backup.read_bytes() != original:
            raise ValueError('a different historical matrix index is already retained') from None
    record['continuation'] = {'original_index_sha256': hashlib.sha256(original).hexdigest(),
                              'offline_verified_trial_manifests': recovered}
    for name in recovered:
        record['trials'][name] = 'finished'
    return record


def run(config_path, manifest, output, cases, additional, *, continue_verified=False):
    config_path, manifest = config_path.resolve(strict=True), manifest.resolve(strict=True)
    output = output.resolve()
    config = json.loads(config_path.read_bytes())
    if 'refinement' in config or 'bench' in config:
        if additional or continue_verified or cases != ['healthy']:
            raise ValueError('configure sweep cases in the parameter file, legacy matrix options cannot be combined')
        import run_sweep
        result = run_sweep.local(run_sweep.plan_for(config), manifest, output)
        print(json.dumps(result, indent=2))
        if result['status'] in ('failed','interrupted'):
            raise RuntimeError('sweep failed, see retained state.json')
        return result
    cells = plan(config, manifest, output, cases, additional)
    record = {'schema': 1, 'config_sha256': digest(config_path), 'manifest_sha256': digest(manifest),
              'network': 'unshaped loopback', 'trials': {name: 'pending' for name, _ in cells}}
    if continue_verified:
        record = resume_after_reduction(record, cells, output)
    else:
        output.mkdir(parents=True, exist_ok=False)
    index = output / 'index.json'

    def save():
        temporary = index.with_suffix('.tmp')
        temporary.write_text(json.dumps(record, indent=2) + '\n')
        temporary.replace(index)

    recovered = {}
    if continue_verified:
        for name in record['continuation']['offline_verified_trial_manifests']:
            recovered[name] = save_verified('commit-moonshot', output/name)
    save()
    for name, binding in recovered.items():
        experiment_retention.finish(output/name, **binding)
    for name, resolved in cells:
        if record['trials'][name] == 'finished':
            continue
        record['trials'][name] = 'running'
        save()
        try:
            execute(resolved, output / name)
            binding = save_verified(resolved['protocol'], output / name)
        except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt):
            record['trials'][name] = 'interrupted-or-failed'
            save()
            raise
        record['trials'][name] = 'finished'
        save()
        experiment_retention.finish(output/name, **binding)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--case', action='append', help='common case (default: healthy); repeatable')
    parser.add_argument('--extra-case', nargs=2, metavar=('PROFILE', 'CASE'), action='append', default=[])
    parser.add_argument('--unshaped-loopback', required=True, action='store_true')
    parser.add_argument('--continue-after-verified-reduction', action='store_true',
                        help='continue pending cells after offline verification of a retained Moonshot trial')
    args = parser.parse_args()
    run(args.config, args.manifest, args.output, args.case or ['healthy'], args.extra_case,
        continue_verified=args.continue_after_verified_reduction)
