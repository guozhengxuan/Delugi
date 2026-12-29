"""Aliyun's fixed-grid live capture and post-release controller replay.

The monitored worker never runs an output verifier. It seals transfer receipts
and terminal process/network evidence. Only the owning supervisor can start
reduction, after checking the bound regional leases and closing the meter.
"""
from pathlib import Path
import time

import campaign_execute as execution
import compact_campaign as contract
import deployment_prepare as prep
import experiment_retention
import failure_logs
import trial_storage


def validate_schedule(plan):
    import adaptive_drain
    cfg = plan['config']
    if 'refinement' in cfg:
        raise ValueError('Post-release verification requires a fixed grid. Select refinement rates from a verified prior run.')
    if any(not adaptive_drain.enabled(t['protocol'], t['case'], cfg['duration']['drain_s'])
           or not t.get('total_honest_input_tps') for t in plan['trials']):
        raise ValueError('Post-release capture requires fixed healthy rates and the five-second adaptive drain')


def verifiers(plan, catalog):
    """Pin controller roles from the existing matched unified release before renting."""
    import counterpart_artifacts as artifacts
    import native_capture
    import unified_publication
    validate_schedule(plan)
    common = catalog.get('common', {}).get('local_verifier')
    bound = {}
    for p in plan['config']['protocols']:
        if p in ('raptr', 'delugi'):
            # validate_artifacts also matches this binary to Linux source files.
            selected = common
        else:
            entry = catalog[p]
            if 'unified_archive' not in entry:
                raise ValueError('offline capture requires unified native releases')
            selected = None
            if p != 'mysticeti-c':
                if not common:
                    raise ValueError('include common.local_verifier from the full unified controller catalog')
                receipt = common['build_receipt']
                products, _ = artifacts.verify_receipt(receipt, p)
                selected = dict(binary=str(products['cli']), build_receipt=receipt)
            pin = unified_publication.validate(entry['unified_archive'], p)['pin']
            native_capture.verifier(p, selected, pin)
        bound[p] = {k: execution.file_binding(v) for k, v in selected.items()} if selected else {}
    return bound


def seal(plan, state, observed, row, directory):
    """Checkpoint only isolated captures. No unverified result or metrics."""
    n, protocol = row['nodes'], row['protocol']
    if (not failure_logs.confirmed(observed, protocol, n)
            or observed['trial_isolation']['phase'] != 'postprocess'
            or observed.get('status') != 'captured'
            or len(observed.get('transfers', {})) != n
            or set(map(str, observed['transfers'])) != set(map(str, range(n)))):
        raise ValueError('incomplete capture or unconfirmed replica cleanup')
    execution.check_trial_environment(plan, state, observed, row)
    path = directory / 'capture.json'
    if path.exists() or path.is_symlink() or (directory/'result.json').exists():
        raise ValueError('capture requires a fresh destination')
    trial_storage.write_result(path, observed)
    row.update(status='captured', capture=execution.file_binding(path),
               resolved_sha256=prep.sha(directory.parent.parent/'resolved'/f'{row["trial_id"]}.json'))


def _binding(state, protocol):
    result = {}
    for key, entry in state['identity']['offline_verifiers'][protocol].items():
        path = Path(entry['path'])
        if path.is_symlink() or execution.file_binding(path) != entry:
            raise ValueError('offline verifier binding changed')
        result[key] = str(path)
    return result


def _verify(directory, captured, protocol, binding):
    if protocol == 'delugi':
        from spec_provenance import verify_spec_unchanged
        verify_spec_unchanged(captured['specification'])
    if protocol in ('raptr', 'delugi'):
        import common_capture
        return common_capture.verify_captured(directory, captured, protocol, binding)
    if protocol == 'commit-moonshot':
        import moonshot_remote
        return moonshot_remote.verify_captured(directory, captured, binding)
    import remote_native
    return remote_native.verify_captured(directory, captured, binding)


def _reduce(plan, state, row, output):
    p, n, cell = row['protocol'], row['nodes'], row['trial_id']
    directory = output/'trials'/cell
    path = directory/'result.json'
    selected = output/'resolved'/f'{cell}.json'
    if (directory.resolve() != directory or path.is_symlink() or path.exists()
            or selected.is_symlink() or prep.sha(selected) != row['resolved_sha256']):
        raise ValueError('unsafe output path or changed trial controls')
    captured = execution.read_trial_result(directory/'capture.json', row['capture']['sha256'])
    if captured.get('status') != 'captured' or not failure_logs.confirmed(captured, p, n):
        raise ValueError('missing isolated capture')
    binding = _binding(state, p)
    execution.check_trial_environment(plan, state, captured, row)
    started = time.monotonic()
    try:
        result = _verify(directory, captured, p, binding)
        if result.get('status') not in ('passed', 'completed'):
            raise ValueError('offline verifier did not confirm success')
    except Exception as error:
        # No measurements are credited on rejected or incomplete evidence.
        # Reload the sealed record, since reducers may mutate it before failing.
        result = execution.read_trial_result(directory/'capture.json', row['capture']['sha256'])
        result.update(status='failed', failure_kind='controller_postprocess',
                      error='post-release verification failed (' + type(error).__name__ + ')')
        if captured.get('verification_failures'):
            result['verification_failures'] = captured['verification_failures']
        if captured.get('failure_kind') == 'raptr_round_shortfall':
            result = captured
            result.update(status='failed', error='insufficient authenticated Raptr progress')
    if result.get('failure_kind') == 'raptr_round_shortfall':
        failure_logs.confirm_cleanup(result, range(n), result['network'], protocol=p, phase='verification')
    if _binding(state, p) != binding:
        raise ValueError('controller verifier changed during replay')
    result['post_release_verification_s'] = time.monotonic() - started
    result, metrics = execution._analyze_trial(plan, state, result, row, execution.read(selected)['effective'], directory)
    result = execution._store_or_fail(path, result, p, n)
    if result['status'] == 'failed':
        if not execution.isolated_replica_failure(result, n, protocol=p, case=row['case']):
            raise ValueError('rejected capture lacks isolation evidence')
        metrics = None
    row.update(status=result['status'], error=result.get('error'), result=execution.file_binding(path), metrics=metrics)


def finish(output, plan, verifiers, *, released):
    """Local only. Caller checks the exact lease identities, including on stops."""
    from aliyun_bench import save
    if released is not True:
        raise ValueError('fleet release must be confirmed before replay')
    output = Path(output).resolve()
    state_path = output/'state.json'
    state = execution.read(state_path)
    if (state['identity'].get('offline_verifiers') != verifiers or not verifiers
            or state['identity']['plan_sha256'] != plan['plan_sha256']
            or execution.read(output/'plan.json') != plan or state.get('active_trial')):
        raise ValueError('offline replay campaign identity mismatch')
    contract.validate_plan(plan)
    trials = {t['id']:t for t in plan['trials']}
    for row in state['rows']:
        if row['status'] != 'captured':
            continue
        target = execution.trial_row(trials[row['trial_id']], plan)
        if any(row.get(k) != v for k,v in target.items() if v is not None):
            raise ValueError('offline cell differs from the approved trial')
        _reduce(plan, state, row, output)
        save(state_path, state)
        directory = output/'trials'/row['trial_id']
        row['retention'] = experiment_retention.finish(
            directory, report=directory/'result.json', sha256=row['result']['sha256'],
            isolated_failure=row['status'] == 'failed')
    if state['status'] == 'awaiting_verification':
        statuses = {r['status'] for r in state['rows']}
        state['status'] = ('completed_with_failures' if 'failed' in statuses else
                           'completed_with_unrun_cells' if 'not_run' in statuses else 'completed')
    if state['status'].startswith('completed'):
        execution.check_progress(plan, state, output)
    execution.table(state['rows'], output/'results.csv')
    save(state_path, state)
    execution.export(state, output)
    return state
