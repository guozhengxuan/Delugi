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


# Digest of the ordered 13 closed fleet receipts through n31-six.
# Earlier reconciliations omit at least one fleet from this authorization.
MISSING_SIX_PRIOR_TEARDOWN = '9693a6f9874e99292a47a782a89d1ebb64fa41a6d09bc81580cd7e6aaee65437'

# The two retries share the previous monetary ceiling and deadline. They
# require a different plan, the 14th closed fleet, and a new one-shot ledger.
PAIR_PLAN_SHA256 = 'd6ba0f492f5ee3391d2525f2f048b34cd9ac14601add9b6d9ca929a4bc88d192'
PAIR_PRIOR_TEARDOWN = '445c98af3b790489778c0179c43b87757f25fda2746f04c4410d3ba1c1ac3821'
PAIR_MAX_OPENING_FEN = cloud.N31_MISSING_SIX_POLICY['stop_fen'] - 8_600
PAIR_KIND = 'aliyun-n31-pair-reconciliation-v1'
PAIR_LAST_GROUP = 'n31-fill'
PAIR_LAST_METER_FEN = 10_438


def check_pair_opening(record):
    """Bind the Raptr and Autobahn retry to its complete, closed history."""
    if (record.get('kind') != PAIR_KIND or record['prior_teardown_sha256'] != PAIR_PRIOR_TEARDOWN
            or record['previous_estimate_fen'] != 49_659
            or len(record['entries']) != 14 or record['entries'][-1]['group'] != PAIR_LAST_GROUP
            or record['entries'][-1]['estimated_increment_fen'] != PAIR_LAST_METER_FEN):
        raise ValueError('pair requires the full 14-fleet history')
    if not 0 < budget.money(record['opening_fen']) <= PAIR_MAX_OPENING_FEN:
        raise ValueError('pair reconciled opening exceeds the reviewed budget')


def check_missing_six_opening(record):
    """Apply the new continuation's narrower gate after replaying its bill."""
    if (record['prior_teardown_sha256'] != MISSING_SIX_PRIOR_TEARDOWN
            or record['previous_estimate_fen'] != 42_952
            or len(record['entries']) != 13 or record['entries'][-1]['group'] != 'n31-six'):
        raise ValueError('missing-six requires the full 13-fleet history')
    if not 0 < budget.money(record['opening_fen']) <= cloud.N31_MISSING_SIX_MAX_OPENING_FEN:
        raise ValueError('missing-six reconciled opening exceeds the reviewed budget')
    # Region subtotals alone may include only some of a region's packages.
    # Require full provider coverage from the very same statement snapshot.
    coverage = _read(Path(record['inputs']['statements'])/'coverage.json', {})
    if (coverage.get('checked_utc') != record['checked_utc']
            or coverage.get('ecs_hosts') != 513
            or coverage.get('packages_n31') != 176 or coverage.get('total_packages') != 176
            or coverage.get('missing_by_group') != {}):
        raise ValueError('missing-six requires complete ECS and transfer package coverage')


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


def _eip_charges(directory, sources, hashes):
    """Bind each nonzero EIP subtotal to its region and closed lease without exposing addresses."""
    totals, seen, inventory = {}, set(), {}
    for group in _read(directory/'eip-groups.json', hashes):
        name, region = group['fleet'], group['region']
        if name not in sources or region not in cloud.REGIONAL_TRAFFIC_CNY:
            raise ValueError('unattributed EIP charges')
        if name not in inventory:
            ids = inventory[name] = {}
            root = Path(sources[name])/'state/monitored-run/testbeds/31'
            for path in sorted(root.glob('*/lease-?.json')):
                lease = _read(path, hashes)
                if lease.get('closed') is not True:
                    raise ValueError('open lease in EIP evidence')
                for package in lease['shared_network']['groups']:
                    for eip in package['eips']:
                        identifier = hashlib.sha256(eip['id'].encode()).hexdigest()
                        if identifier in ids:
                            raise ValueError('duplicate EIP lease identity')
                        ids[identifier] = lease['plan']['region']
        subtotal = Decimal(0)
        for item in group['items']:
            identifier = item['resource_sha256']
            if identifier in seen or inventory[name].get(identifier) != region:
                raise ValueError('duplicate or unmatched EIP charge')
            seen.add(identifier)
            subtotal += _amount(item['bill_cny'])
        if not subtotal or subtotal != _amount(group['bill_cny']):
            raise ValueError('inconsistent EIP subtotal')
        totals[name] = totals.get(name, Decimal(0)) + subtotal
    return totals


def _bills(directory, sources, excluded, hashes, *, pending=None):
    selected = set(sources)
    overview = _read(directory/'overview.json', hashes)
    products = _unique(overview['rows'], 'ProductCode')
    if (set(products) != {'ecs', 'cdt', 'eip', 'cbwp'}
            or any(row['Currency'] != 'CNY' for row in products.values())):
        raise ValueError('unexpected billing scope or currency')
    ecs = _unique(_read(directory/'all-ecs.json', hashes), 'group')
    if pending is not None:
        # Provider has no ECS row for an unposted group. The meter reserve
        # below still applies even when the entire latest bill is missing.
        ecs.setdefault(pending, dict(count=0, cny='0'))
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
    # Preserve zero-charge historical snapshots byte-for-byte. Positive charges
    # require itemized provider evidence, even if they round to less than one fen.
    eips = (_eip_charges(directory, sources, hashes)
            if _amount(products['eip']['PretaxGrossAmount']) else {})
    # Include excluded ECS in the account cross-check, never in the series carry.
    gross = dict(ecs=sum(_amount(r['cny']) for r in ecs.values()),
                 cdt=sum(sum(group.values()) for group in transfer.values()), eip=sum(eips.values()), cbwp=0)
    posted = Decimal(0)
    for name, product in products.items():
        charge = _amount(product['PretaxAmount'])
        if (gross[name] != _amount(product['PretaxGrossAmount'])
                or gross[name] != charge + _amount(product['RoundDownDiscount'])):
            raise ValueError('gross detail and BSS overview disagree or require manual allocation')
        posted += charge
    return overview['checked_utc'], posted, ecs, transfer, eips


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
    # A historical reservation keeps the ceiling of its own signed-off plan.
    # Do not change the fields or digests of prior reconciliation snapshots.
    policy = authorization.get('monitored_budget')
    ceiling = cloud.N50_CEILING_FEN
    if policy == cloud.N31_SIX_POLICY:
        if (not cloud.pooled_policy(policy, count) or 'reconciliation' not in authorization
                or authorization.get('replacement_authorization') is not True):
            raise ValueError('invalid historical six-trial authorization')
        ceiling = cloud.N31_SIX_CEILING_FEN
    if policy == cloud.N31_MISSING_SIX_POLICY:
        pair = authorization.get('plan_sha256') == PAIR_PLAN_SHA256
        prior = PAIR_PRIOR_TEARDOWN if pair else MISSING_SIX_PRIOR_TEARDOWN
        maximum = PAIR_MAX_OPENING_FEN if pair else cloud.N31_MISSING_SIX_MAX_OPENING_FEN
        if (not cloud.pooled_policy(policy, count) or 'reconciliation' not in authorization
                or authorization.get('replacement_authorization') is not True
                or authorization.get('prior_teardown_sha256') != prior
                or (not pair and authorization.get('plan_sha256') != cloud.N31_MISSING_SIX_PLAN_SHA256)
                or not 0 < budget.money(authorization.get('prior_setup_fen')) <= maximum):
            raise ValueError('invalid historical pair authorization' if pair
                             else 'invalid historical missing-six authorization')
        ceiling = cloud.N31_MISSING_SIX_CEILING_FEN
    if (ledger['authorization_sha256'] != budget.digest(authorization)
            or ledger['ceiling_fen'] != ceiling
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


def _pair_coverage(directory, latest, checked, ecs, cdt, hashes):
    """Cross-check the newest day's posted rows against the provider overview."""
    coverage = _read(directory/'coverage.json', hashes)
    status = _read(directory/'snapshot-status.json', hashes)
    daily = _read(directory/'daily.json', hashes)
    transfers = _read(directory/'latest-transfer.json', hashes)
    if (status.get('stable') is not True or status.get('balanced') is not True
            or status['detail'] != status['overview']
            or coverage.get('checked_utc') != checked):
        raise ValueError('pair requires stable and balanced provider coverage')
    hosts = ecs[PAIR_LAST_GROUP]['count']
    if (type(hosts) is not int or not 0 <= hosts <= 31
            or coverage.get('ecs_hosts') != 513 + hosts
            or sum(e['count'] for e in ecs.values()) != 513 + hosts
            or daily['ecs']['rows'] != hosts or daily['cdt']['rows'] != len(transfers)
            or _amount(daily['ecs']['amount_cny']) != _amount(ecs[PAIR_LAST_GROUP]['cny'])
            or _amount(daily['cdt']['amount_cny']) != sum(cdt.values())):
        raise ValueError('pair requires matching daily and monthly ECS and CDT coverage')
    # Bind transfer rows to the exact package identifiers and geography of
    # the closed lease. A package can have more than one line per hour.
    packages = {}
    for path in sorted((latest/'state/monitored-run/testbeds/31').glob('*/lease-?.json')):
        lease = _read(path, hashes)
        if lease.get('closed') is not True:
            raise ValueError('open lease in transfer coverage')
        for group in lease['shared_network']['groups']:
            identifier = hashlib.sha256(group['id'].encode()).hexdigest()
            if identifier in packages:
                raise ValueError('duplicate package in transfer coverage')
            packages[identifier] = lease['plan']['region']
    if len(packages) != 16:
        raise ValueError('incomplete closed package coverage')
    periods, amounts = {}, {}
    for row in transfers:
        key, region = row['identifier_sha256'], row['region']
        seconds = _amount(row['period'])
        if (packages.get(key) != region or region not in cdt or row['unit'] != '秒'
                or not 0 < seconds <= 3600 or seconds != int(seconds)):
            raise ValueError('unexpected latest-package coverage')
        periods[key] = periods.get(key, 0) + int(seconds)
        amounts[region] = amounts.get(region, 0) + _amount(row['charge'])
    missing = 16 - len(periods)
    if (coverage.get('total_packages') != 192 or coverage.get('packages_n31') != 192 - missing
            or coverage.get('missing_by_group') != ({PAIR_LAST_GROUP:missing} if missing else {})
            or any(seconds > 3600 for seconds in periods.values())
            or any(amounts.get(region, 0) != value for region,value in cdt.items())):
        raise ValueError('mismatched package coverage or regional transfer totals')
    return hosts == 31 and not missing and all(seconds == 3600 for seconds in periods.values())


def reconcile_pair(statements, fleets, exclude_ecs=()):
    """Reconcile the 13 posted fleets and carry the 14th until fully posted."""
    return reconcile(statements, fleets, exclude_ecs, pair=True)


def reconcile(statements, fleets, exclude_ecs=(), *, pair=False):
    """Recompute every entry from ordered private evidence directories."""
    hashes = {}
    directory = Path(statements).resolve()
    sources = [{'group': name, 'private': str(Path(path).resolve())} for name, path in fleets]
    selected = {name: row['private'] for name, row in _unique(sources, 'group').items()}
    if pair and (len(sources) != 14 or sources[-1]['group'] != PAIR_LAST_GROUP):
        raise ValueError('pair requires the full 14-fleet history')
    pending = PAIR_LAST_GROUP if pair else None
    checked, posted, ecs, transfer, eips = _bills(directory, selected, exclude_ecs, hashes, pending=pending)
    previous = None
    instances = set()
    entries = []
    total = Decimal(0)
    last_cleanup = None
    for source in sources:
        name, root = source['group'], Path(source['private'])
        count = 31 if name == pending else ecs[name]['count']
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
            if name != pending and set(cdt) != set(cloud.REGIONAL_TRAFFIC_CNY):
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
        total += compute + traffic + eips.get(name, Decimal(0))
        entries.append(dict(group=name, hosts=count, cleanup_utc=at,
                            cleanup_sha256=hashes[str(root/'verified-cleanup.json')],
                            estimated_increment_fen=modeled, ecs_cny=str(compute), cdt_cny=str(traffic)))
        if name in eips:
            entries[-1]['eip_cny'] = str(eips[name])
    if previous is None or total <= 0:
        raise ValueError('at least one billed complete fleet required')
    opening = budget.money(int((total * 100).to_integral_value(rounding=ROUND_CEILING)))
    extra = {}
    ceiling = cloud.N50_CEILING_FEN
    stop = cloud.N31_EXTENDED_POLICY['stop_fen']
    if pair:
        if (previous != 49_659 or modeled != PAIR_LAST_METER_FEN
                or budget.digest([e['cleanup_sha256'] for e in entries]) != PAIR_PRIOR_TEARDOWN):
            raise ValueError('pair requires the reviewed closed history and prior meter')
        complete = _pair_coverage(directory, root, checked, ecs, cdt, hashes)
        latest = compute + traffic + eips.get(PAIR_LAST_GROUP, Decimal(0))
        posted_fen = int((latest * 100).to_integral_value(rounding=ROUND_CEILING))
        charged = posted_fen if complete else max(posted_fen, PAIR_LAST_METER_FEN)
        if not complete:
            # Round the settled prefix and latest reserve separately. Never
            # subtract posted partial fees from the carry a second time.
            opening = int(((total - latest) * 100).to_integral_value(rounding=ROUND_CEILING)) + charged
        extra['pair_carry'] = dict(complete=complete, posted_fen=posted_fen,
                                   charged_fen=charged, reserved_fen=charged-posted_fen)
        ceiling = cloud.N31_MISSING_SIX_CEILING_FEN
        stop = cloud.N31_MISSING_SIX_POLICY['stop_fen']
    return dict(kind=PAIR_KIND if pair else 'aliyun-n31-reconciliation-v1', currency='CNY', billing_final=False,
                checked_utc=checked, account_posted_cny=str(posted), entries=entries,
                prior_teardown_sha256=budget.digest([e['cleanup_sha256'] for e in entries]),
                previous_estimate_fen=previous, gross_cny=str(total), opening_fen=opening,
                ceiling_fen=ceiling, remaining_fen=ceiling-opening,
                stop_headroom_fen=stop-opening, **extra,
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
                        inputs['exclude_ecs'], pair=saved.get('kind') == PAIR_KIND)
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
