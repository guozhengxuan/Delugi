"""Per-trial placement for paired experiments on one dedicated g9i fleet."""
import copy
import json
import math
from pathlib import Path

from compact_campaign import digest


def policy(config, cell):
    return dict(trial_id=cell['id'], trial_vcpus=cell['trial_vcpus'],
                config_sha256=digest(config))


def placement(resolved, published):
    """Never change a cached publication or carry an earlier trial's mask forward."""
    setting = resolved['effective'].get('affinity')
    config = resolved.get('requested', {})
    if not setting:
        if any('trial_vcpus' in arm for arm in config.get('schedule', [])):
            raise ValueError('missing CPU trial binding')
        return published
    from compact_campaign import _scheduled_trial, _identify_trial
    trial = next((t for t in (_identify_trial(_scheduled_trial(a, resolved['nodes']), i)
                              for i, a in enumerate(config['schedule']))
                  if t['id'] == setting.get('trial_id')), None)
    if (not trial or policy(config, trial) != setting or trial['protocol'] != resolved['protocol']
            or trial['total_honest_input_tps'] != resolved['effective']['total_honest_input_tps']
            or config.get('host_vcpus') != 8 or resolved['nodes'] != 31):
        raise ValueError('unbound CPU trial controls')
    selected = copy.deepcopy(published)
    hosts = selected.get('inventory', selected)['hosts']
    if len(hosts) != resolved['nodes'] or sorted(h['replica'] for h in hosts) != list(range(len(hosts))):
        raise ValueError('incomplete CPU pilot fleet')
    for host in hosts:
        budget = host['budget']
        if (budget['cpus'] != list(range(8)) or budget['memory_bytes'] != 32 * 2**30
                or budget['enforcement'] != 'dedicated_host' or 'affinity' in budget):
            raise ValueError('expected a fresh dedicated 8-vCPU host allocation')
        budget['affinity'] = dict(setting, replica=host['replica'])
    return selected


def supervisor(path, nonce, *, failed=False):
    """Read one completion record from the authenticated SSH command stream."""
    summary = None
    with Path(path).open('rb') as stream:
        for line in stream:
            if b'deployment_resource_summary' not in line:
                continue
            value = json.loads(line)
            if value.get('event') != 'deployment_resource_summary':
                continue
            if (summary is not None or value.get('nonce') != nonce or type(value.get('exit_code')) is not int
                    or (not failed and value['exit_code'] != 0)
                    or value.get('owned_group_cleanup', {}).get('group_empty') is not True):
                raise ValueError('invalid CPU supervisor receipt')
            summary = value
    if summary is None and not failed:
        raise ValueError('missing CPU supervisor receipt')
    return summary


def collect(output, result, replicas, failures):
    """Keep verified host observations on a nonzero dispatch, before reducing logs."""
    records = {}
    missing = []
    for i in replicas:
        receipt = supervisor(Path(output)/f"supervisor-{i}.log", result['nonce'], failed=i in failures)
        if receipt is None:
            missing.append(i)
        else:
            records[i] = receipt
    result['cpu_resources'] = records
    if missing:
        result['cpu_missing_replicas'] = sorted(missing)


def summaries(result):
    return result['completion'] if 'completion' in result else result['cpu_resources']


def check(plan, row, result):
    """Recheck the placement observations both at completion and on offline replay."""
    if 'trial_vcpus' not in row:
        completed = result.get('completion')
        if 'cpu_resources' in result or 'cpu_missing_replicas' in result or (isinstance(completed, dict) and any(
                'affinity' in r.get('effective_budget', {}) for r in completed.values() if isinstance(r, dict))):
            raise ValueError('unscheduled CPU treatment')
        return
    cell = next(t for t in plan['trials'] if t['id'] == row['trial_id'])
    intended = policy(plan['config'], cell)
    n = row['nodes']
    failed = result.get('status') == 'failed'
    if failed:
        from failure_logs import confirmed
        if not confirmed(result, row['protocol'], n):
            raise ValueError('unconfirmed failed CPU trial')
    # On a failed Raptr poll the cleanup RPC retains the same per-host
    # resource summaries, including early exits that never reached completion.
    if failed and row['protocol'] == 'raptr' and 'completion' not in result:
        records = result.get('cleanup')
    else:
        records = result.get('completion', result.get('cpu_resources'))
    cleanup = {str(k): v for k,v in result.get('cleanup', {}).items()} if failed else {}
    missing = result.get('cpu_missing_replicas', [])
    if (not isinstance(missing, list) or any(type(i) is not int or not 0 <= i < n for i in missing)
            or sorted(set(missing)) != missing
            or any(not failed or not cleanup.get(str(i), {}).get('exit_code') for i in missing)
            or not isinstance(records, dict) or len(records) + len(missing) != n
            or {str(k) for k in records} != {str(i) for i in range(n) if i not in missing}
            or type(row['trial_vcpus']) is not int or row['trial_vcpus'] != cell['trial_vcpus']
            or not result.get('nonce')):
        raise ValueError('incomplete CPU treatment')
    for key, r in records.items():
        budget = r['effective_budget']
        obs = budget['affinity']
        pairs = obs['sibling_pairs']
        if (not isinstance(pairs, list) or len(pairs) != 4
                or any(not isinstance(pair, list) or len(pair) != 2
                       or any(type(i) is not int for i in pair) or pair != sorted(pair) for pair in pairs)
                or pairs != sorted(pairs) or sorted(i for pair in pairs for i in pair) != list(range(8))):
            raise ValueError('invalid SMT topology')
        selected = sorted(i for pair in pairs[:cell['trial_vcpus']//2] for i in pair)
        # Failed observations are diagnostic only. Permit a short or empty
        # sampling interval but still check every binding and the exact exit.
        expected = cleanup.get(str(key), {}).get('exit_code') if failed else 0
        empty = failed and obs['samples'] == 0
        if (r.get('nonce') != result['nonce'] or type(r.get('exit_code')) is not int
                or type(expected) is not int or r['exit_code'] != expected
                or r.get('owned_group_cleanup', {}).get('group_empty') is not True
                or obs['policy'] != dict(intended, replica=int(key))
                or obs['mask'] != selected or budget['cpus'] != selected
                or budget['cpu_enforcement'] != 'inherited_process_affinity'
                or any(type(obs[k]) is not int or (obs[k] != 0 if empty else obs[k] <= 0) for k in (
                    'samples', 'tasks_checked', 'max_processes', 'max_threads'))
                or (not failed and obs['samples'] < max(2, row['duration_s']))
                or obs['tasks_checked'] < obs['samples']
                or obs['max_threads'] < obs['max_processes']):
            raise ValueError('unverified replica CPU placement')


def metrics(result):
    """Whole supervised child lifetime. Native offline validation can be included."""
    masks, cpu, peak, samples = {}, [], [], []
    for key, r in summaries(result).items():
        audit = r['effective_budget']['affinity']
        masks[str(key)] = audit['sibling_pairs']
        samples.append(audit['samples'])
        usage = r.get('child_cpu_seconds')
        seconds = (usage['user'] + usage['system'] if usage is not None
                   else r['child_user_seconds'] + r['child_system_seconds'])
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError('invalid process CPU time')
        cpu.append(seconds)
        peak.append(r['child_peak_rss_bytes'])
    return dict(cpu_topology_sha256=digest(masks), cpu_min_samples=min(samples),
                supervised_cpu_seconds=math.fsum(cpu), largest_child_peak_rss_bytes=max(peak))
