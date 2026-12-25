"""Offline, provisional CNY ledger for a series of supervised 31-host leases.

Read the archived BSS overview, grouped instance bills and closed fleet evidence.
Keep the original one-shot reservation ledgers intact. A reconciliation alone
does not authorize dispatch or mark any provider invoice settled.
"""
from __future__ import annotations

import argparse
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_CEILING
import hashlib
import json
import os
from pathlib import Path

import alibaba_deployment as cloud
import campaign_budget as budget


def _amount(value):
    try:
        amount = Decimal(str(value))
    except InvalidOperation as error:
        raise ValueError('invalid CNY amount') from error
    if (not amount.is_finite() or amount < 0 or amount > 1_000_000
            or amount.as_tuple().exponent < -12):
        raise ValueError('expected a nonnegative CNY billing amount')
    return amount


def _read(path, hashes):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > budget.MAX_BYTES:
        raise ValueError('missing, linked or oversized ledger input')
    raw = path.read_bytes()
    hashes[str(path)] = hashlib.sha256(raw).hexdigest()
    return json.loads(raw, parse_float=Decimal)


def _unique(rows, key):
    indexed = {row[key]: row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError('duplicate billing or region record')
    return indexed


def _bills(directory, selected, excluded, hashes):
    overview = _read(directory/'overview.json', hashes)
    products = _unique(overview['rows'], 'ProductCode')
    if (set(products) != {'ecs', 'cdt', 'eip', 'cbwp'}
            or any(row['Currency'] != 'CNY' for row in products.values())):
        raise ValueError('unexpected billing scope or currency')
    ecs = _unique(_read(directory/'all-ecs.json', hashes), 'group')
    if selected & set(excluded) or set(ecs) != selected | set(excluded):
        raise ValueError('every ECS group must be included or explicitly excluded')
    transfer = {}
    for row in _read(directory/'cdt-groups.json', hashes):
        fleet, region = row['fleet'], row['region']
        cost = _amount(row['bill_cny'])
        if fleet == 'other' and region == 'unmatched' and cost == 0:
            continue
        if fleet not in selected or region not in cloud.REGIONAL_TRAFFIC_CNY:
            raise ValueError('unattributed CDT charges or unexpected region')
        if region in transfer.setdefault(fleet, {}):
            raise ValueError('duplicate CDT fleet and region')
        transfer[fleet][region] = cost
    # Include excluded ECS in the account cross-check, never in the series carry.
    gross = dict(ecs=sum(_amount(r['cny']) for r in ecs.values()),
                 cdt=sum(sum(group.values()) for group in transfer.values()), eip=0, cbwp=0)
    posted = Decimal(0)
    for name, product in products.items():
        charge = _amount(product['PretaxAmount'])
        if (gross[name] != _amount(product['PretaxGrossAmount'])
                or gross[name] != charge + _amount(product['RoundDownDiscount'])):
            raise ValueError('gross detail and BSS overview disagree or require manual allocation')
        posted += charge
    return overview['checked_utc'], posted, ecs, transfer


def _closed_fleet(root, count, instances, hashes):
    proof = _read(root/'verified-cleanup.json', hashes)
    regions = _unique(proof['regions'], 'region')
    if (proof['ok'] is not True or set(regions) != set(cloud.REGIONAL_TRAFFIC_CNY)
            or any(r['closed'] is not True or r['remaining'] != {} for r in regions.values())):
        raise ValueError('incomplete fleet teardown')
    sizes = sorted(r['instances'] for r in regions.values() if r['instances'])
    if (not sizes or type(count) is not int or sum(sizes) != count or count > 31
            or (count == 31 and tuple(sizes) != cloud.POOLED_LAYOUTS[31])
            or any(r['disks'] != r['instances'] for r in regions.values())):
        raise ValueError('cleanup and billed ECS counts differ')
    ledger = _read(root/'ledger.json', hashes)
    # Verify the historical ledger seal and its original authorization without
    # opening a lock file or writing any part of the historical lease.
    seal = ledger.pop('state_sha256')
    if seal != budget.digest(ledger) or ledger['kind'] != budget.KIND:
        raise ValueError('invalid historical reservation ledger')
    authorization = _read(root/'authorization.json', hashes)
    if (ledger['authorization_sha256'] != budget.digest(authorization)
            or ledger['ceiling_fen'] != cloud.N50_CEILING_FEN
            or authorization['budget_fen'] != ledger['ceiling_fen']):
        raise ValueError('historical campaign authorization differs')
    leases = list(ledger['leases'].values())
    ids = [host for lease in leases for host in lease['instance_ids']]
    if (sorted(len(x['instance_ids']) for x in leases) != sizes
            or any(x['status'] != 'active' for x in leases)
            or len(set(ids)) != count or instances.intersection(ids)):
        raise ValueError('duplicate hosts or incompatible reservation history')
    instances.update(ids)
    if count < 31:
        if any(r['eips'] or r['packages'] for r in regions.values()):
            raise ValueError('partial fleet has unaccounted network resources')
    elif any(r['eips'] != r['instances'] or r['packages'] != (r['instances'] + 1)//2
             for r in regions.values()):
        raise ValueError('incomplete shared bandwidth cleanup')
    return proof['at'], authorization


def reconcile(statements, fleets, exclude_ecs=()):
    """Recompute every entry from ordered private evidence directories."""
    hashes = {}
    directory = Path(statements).resolve()
    sources = [{'group': name, 'private': str(Path(path).resolve())} for name, path in fleets]
    selected = set(_unique(sources, 'group'))
    checked, posted, ecs, transfer = _bills(directory, selected, exclude_ecs, hashes)
    previous = None
    instances = set()
    entries = []
    total = Decimal(0)
    last_cleanup = None
    for source in sources:
        name, root = source['group'], Path(source['private'])
        count = ecs[name]['count']
        at, authorization = _closed_fleet(root, count, instances, hashes)
        carry = budget.money(authorization.get('prior_setup_fen', 0))
        closed = datetime.fromisoformat(at)
        if (closed >= datetime.fromisoformat(checked)
                or last_cleanup is not None and closed <= last_cleanup):
            raise ValueError('fleet order or bill snapshot predates cleanup')
        last_cleanup = closed
        cdt = transfer.get(name, {})
        modeled = None
        if count == 31:
            if set(cdt) != set(cloud.REGIONAL_TRAFFIC_CNY):
                raise ValueError('missing regional CDT evidence')
            end = _read(root/'state/monitored-run/end.json', hashes)['estimate_through_last_sample']
            modeled = budget.money(end['compute_fen']) + budget.money(end['traffic_fen'])
            if 'reconciliation' in authorization:
                # A later attempt may have started from a reconciled balance.
                # Check the frozen prior snapshot against the exact closed prefix.
                old = _bound_record(authorization['reconciliation'], hashes)
                if (old['previous_estimate_fen'] != previous or old['opening_fen'] != carry
                        or old['prior_teardown_sha256'] != authorization.get('prior_teardown_sha256')
                        or old['prior_teardown_sha256'] != budget.digest([e['cleanup_sha256'] for e in entries])):
                    raise ValueError('prior reconciliation does not match the closed fleet history')
                previous = carry
            if ((previous is not None and previous != carry)
                    or carry != budget.money(end['prior_setup_fen'])
                    or carry + modeled != budget.money(end['estimated_fen'])):
                raise ValueError('historical monitor chain is inconsistent')
            previous = carry + modeled
        elif previous is not None or cdt:
            raise ValueError('only initial network-free partial starts can precede the meter chain')
        compute, traffic = _amount(ecs[name]['cny']), sum(cdt.values(), Decimal(0))
        total += compute + traffic
        entries.append(dict(group=name, hosts=count, cleanup_utc=at,
                            cleanup_sha256=hashes[str(root/'verified-cleanup.json')],
                            estimated_increment_fen=modeled, ecs_cny=str(compute), cdt_cny=str(traffic)))
    if previous is None or total <= 0:
        raise ValueError('at least one billed complete fleet required')
    opening = budget.money(int((total * 100).to_integral_value(rounding=ROUND_CEILING)))
    return dict(kind='aliyun-n31-reconciliation-v1', currency='CNY', billing_final=False,
                checked_utc=checked, account_posted_cny=str(posted), entries=entries,
                prior_teardown_sha256=budget.digest([e['cleanup_sha256'] for e in entries]),
                previous_estimate_fen=previous, gross_cny=str(total), opening_fen=opening,
                ceiling_fen=cloud.N50_CEILING_FEN, remaining_fen=cloud.N50_CEILING_FEN-opening,
                stop_headroom_fen=cloud.N31_EXTENDED_POLICY['stop_fen']-opening,
                inputs=dict(statements=str(directory), fleets=sources, exclude_ecs=sorted(exclude_ecs)),
                sha256=hashes)


def write(path, record):
    """Create one immutable snapshot. A newer bill requires a new path."""
    path = Path(path).absolute()
    raw = (json.dumps(record, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return dict(path=str(path), sha256=hashlib.sha256(raw).hexdigest())


def _bound_record(binding, hashes):
    if (not isinstance(binding, dict) or set(binding) != {'path', 'sha256'}
            or not isinstance(binding['path'], str) or not Path(binding['path']).is_absolute()):
        raise ValueError('an absolute reconciliation path and digest are required')
    saved = _read(binding['path'], hashes)
    if hashes[str(Path(binding['path']))] != budget.identity(binding['sha256']):
        raise ValueError('reconciliation binding changed')
    return saved


def verify(binding):
    saved = _bound_record(binding, {})
    inputs = saved['inputs']
    current = reconcile(inputs['statements'], [(f['group'], f['private']) for f in inputs['fleets']],
                        inputs['exclude_ecs'])
    if budget.digest(current) != budget.digest(saved):
        raise ValueError('bill, cleanup, historical meter or ledger changed')
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--statements', required=True, type=Path)
    parser.add_argument('--fleet', action='append', nargs=2, required=True, metavar=('GROUP', 'PRIVATE_DIR'))
    parser.add_argument('--exclude-ecs', action='append', default=[])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    record = reconcile(args.statements, args.fleet, args.exclude_ecs)
    binding = write(args.output, record)
    verify(binding)
    print(json.dumps(dict(reconciliation=binding,
                          **{k:v for k,v in record.items() if k not in ('inputs','entries','sha256')}), indent=2))


if __name__ == '__main__':
    main()
