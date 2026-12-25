"""China-site BGP Internet Shared Bandwidth lifecycle for an owned ECS lease.

The caller holds the regional lease lock. Only ensure() creates resources.
Each charged operation has a persistent token and a unique ownership marker.
No create, add, or associate request may run during refresh or destruction.
"""
from __future__ import annotations

from datetime import datetime, timezone
from itertools import zip_longest
import ipaddress
import re
import time
import uuid

from alibaba_bandwidth_quotas import METER
from alibaba_deployment import pooled_policy, SHARED_RATES_MBPS, save


CAP_FIELD = 'CommonBandwidthPackageIpBandwidth'
POLL_ATTEMPTS = 45
# Only a definitive refusal of the *first* create attempt can be distinguished
# from a lost response. Conflicts, timeouts and token expiry stay uncertain.
CREATE_REFUSALS = (
    'QuotaExceeded.', 'BandwidthPackage.QuotaExceeded', 'InsufficientBalance',
    'ResourceNotEnough.', 'InvalidParameter', 'InvalidBandwidth.', 'IllegalParam.',
    'InvalidRegion.', 'InvalidRegionId.', 'Forbidden.', 'UnsupportedFeature.',
    'OperationFailed.UpgradeCdtServiceFirst', 'OperationFailed.InsufficientEIP',
    'OperationFailed.ResourceNotEnough', 'FrequentPurchase.EIP',
)


class _Refused(RuntimeError):
    """Explicit client rejection before the provider created a resource."""


def client(credentials, region):
    """Return a region-bound RPC callable. Never log a raw SDK exception.

    The pinned VPC 6.6.6 typed response models discard the per-address
    CommonBandwidthPackageIpBandwidth field from *both* Describe calls.
    Use the same signed RPC interface as that SDK, retaining its JSON body.
    EipBandwidth describes the old standalone limit, not the secondary cap.
    """
    from alibabacloud_vpc20160428.client import Client
    from alibabacloud_tea_openapi.models import Config, OpenApiRequest, Params
    from alibabacloud_openapi_util.client import Client as OpenApiUtil
    from alibabacloud_tea_util.models import RuntimeOptions

    sdk = Client(Config(access_key_id=credentials['AccessKey ID'],
                        access_key_secret=credentials['AccessKey Secret'],
                        region_id=region, endpoint=f'vpc.{region}.aliyuncs.com',
                        connect_timeout=20000, read_timeout=20000))

    def request(action, **fields):
        params = Params(action=action, version='2016-04-28', protocol='HTTPS',
                        pathname='/', method='POST', auth_type='AK', style='RPC',
                        req_body_type='formData', body_type='json')
        query = OpenApiUtil.query(dict(fields, RegionId=region))
        return sdk.call_api(params, OpenApiRequest(query=query),
                            RuntimeOptions(autoretry=False))['body']

    return request


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _wait(read, message):
    for index in range(POLL_ATTEMPTS):
        if index:
            time.sleep(1)
        item = read()
        if item:
            return item
    raise TimeoutError(message)


def _now():
    return datetime.now(timezone.utc)


def _members(package):
    block = package.get('PublicIpAddresses') or {}
    _check(not block or 'PublicIpAddresse' in block, 'unknown VPC package member format')
    rows = block.get('PublicIpAddresse', [])
    result = {r['AllocationId']: r for r in rows}
    _check(len(result) == len(rows) and all(r.get('IpType', 'EIP') == 'EIP' for r in rows),
           'ambiguous package membership')
    return result


class Network:
    """All records are children of the same durable lease state as the ECS IDs."""

    def __init__(self, lease):
        self.lease = lease
        self.state = lease.state
        self.plan = lease.plan
        self.region = self.plan['region']
        self.run = self.state['run_id']
        size = self.plan['shared_bandwidth']['eips_per_package']
        self.rate = self.plan['internet_max_bandwidth_out']
        _check(self.plan['internet_charge_type'] == METER and
               type(self.rate) is int and self.rate in SHARED_RATES_MBPS and
               type(size) is int and size in (1, 2), 'unsupported shared bandwidth plan')
        ids = sorted(i for b in self.state.get('batches', []) for i in b.get('ids', []))
        self.ids = ids
        self.layout = [ids[i:i + size] for i in range(0, len(ids), size)]
        self.data = self.state.get('shared_network')
        if self.data is not None:
            _check(self.data['region'] == self.region and self.data['run_id'] == self.run and
                   self.layout == [[x['instance_id'] for x in g['eips']] for g in self.groups],
                   'saved shared network differs from exact lease')
            records = [r for g in self.groups for r in [g] + g['eips']]
            live_ids = [r['id'] for r in records if 'id' in r]
            _check(len(set(live_ids)) == len(live_ids), 'duplicate resource IDs in shared network ledger')
            for rec in records:
                _check(rec['name'].startswith(f'Delugi-{self.run}-') and
                       re.fullmatch(r'Delugi-[a-f0-9]{32}', rec['marker']) and
                       ('id' not in rec or rec.get('create_token')), 'invalid resource ownership marker')

    @property
    def groups(self):
        return self.data['groups']

    def _save(self):
        save(self.lease.path, self.state)

    def _call(self, action, **fields):
        if action.startswith(('Create', 'Allocate', 'Add', 'Associate', 'Modify')):
            if not action.startswith(('Create', 'Allocate')):
                from alibaba_deployment import require_monitor
                require_monitor(self.plan)
            expiry = datetime.fromisoformat(self.state['expires_at'].replace('Z', '+00:00'))
            _check(expiry > _now(), 'lease expired during network setup')
        try:
            result = self.lease.vpc(action, **fields)
        except Exception as exc:
            code = str(getattr(exc, 'code', 'unavailable'))
            if not re.fullmatch('[a-zA-Z0-9_.-]{1,90}', code):
                code = 'unavailable'
            # OpenAPI ClientException uses status_code. Older TeaException
            # instances expose statusCode only. Never infer refusal from code
            # alone, as an unavailable response may conceal a charged create.
            status = getattr(exc, 'status_code', None)
            if status is None:
                status = getattr(exc, 'statusCode', None)
            # Aliyun can decline the package order after ECS acquisition.
            # Only the documented, exact 400 is a definitive risk refusal.
            # _create still requires the first attempt and _recover still
            # checks the live name and ownership before releasing the lease.
            rejected = ((status in (400, 403, 404) and code.startswith(CREATE_REFUSALS))
                        or (action == 'CreateCommonBandwidthPackage' and status == 400
                            and code == 'RISK.RISK_CONTROL_REJECTION'))
            error = _Refused if rejected else RuntimeError
            raise error(f'VPC {action} failed ({code}), retain the lease ledger') from None
        _check(isinstance(result, dict) and result.get('RequestId'),
               'missing VPC acknowledgement, retain lease ledger')
        if not action.startswith('Describe'):
            self.state.setdefault('requests', []).append(
                dict(operation=action, at=_now().isoformat(), request_id=result['RequestId']))
        return result

    def _token(self, record, key):
        if key not in record:
            record[key] = uuid.uuid4().hex
            self._save()
        return record[key]

    def _lookup(self, record):
        """ID is mandatory except to recover a lost create reply by unique markers."""
        eip = 'instance_id' in record
        key = 'AllocationId' if eip else 'BandwidthPackageId'
        field, array = (('EipAddresses', 'EipAddress') if eip else
                        ('CommonBandwidthPackages', 'CommonBandwidthPackage'))
        query = ({key: record['id']} if 'id' in record else
                 {'EipName' if eip else 'Name': record['name']})
        result = self._call('Describe' + field, PageSize=50, **query)
        rows = result.get(field, {}).get(array, [])
        _check(result.get('TotalCount') == len(rows) <= 1, 'incomplete or ambiguous VPC lookup')
        if not rows:
            return None
        row = rows[0]
        self._owned(record, row)
        return row

    def _owned(self, record, row):
        eip = 'instance_id' in record
        key = 'AllocationId' if eip else 'BandwidthPackageId'
        _check(row.get('RegionId') == self.region and row.get('Name') == record['name'] and
               row.get('Description') == record['marker'] and row.get(key) and
               row[key] == record.get('id', row[key]), 'shared resource ownership mismatch')
        if eip:
            address = row['IpAddress']
            _check(ipaddress.IPv4Address(address).is_global and record.get('ip', address) == address,
                   'EIP public IPv4 address changed')
            if row.get('InstanceId'):
                _check(row['InstanceId'] == record['instance_id'] and
                       row.get('InstanceType') == 'EcsInstance', 'foreign EIP attachment')
        else:
            allowed = {e['id'] for e in record['eips'] if 'id' in e}
            _check(set(_members(row)) <= allowed, 'package contains an unowned address')

    def _create(self, record, action, **fields):
        if 'id' not in record:
            # Check before recording an intent. If the supervisor stops
            # here there must be no ambiguous create token to reconcile.
            from alibaba_deployment import require_monitor
            require_monitor(self.plan)
            # Journal before dispatch. Retries never substitute a different token.
            first = 'create_token' not in record
            token = self._token(record, 'create_token')
            if record.pop('refused', False):
                self._save()
                first = True
            try:
                reply = self._call(action, Name=record['name'], Description=record['marker'],
                                   ClientToken=token, ISP='BGP', **fields)
            except _Refused:
                if first:
                    record['refused'] = True
                    self._save()
                raise
            if 'instance_id' in record:
                record.update(id=reply['AllocationId'], ip=reply['EipAddress'])
            else:
                record['id'] = reply['BandwidthPackageId']
            self._save()
        return _wait(lambda: self._lookup(record), 'created resource not yet visible')

    def _package(self, group, row=None, *, polling=False):
        if row is None:
            row = self._lookup(group)
        _check(row and row.get('Status') in ('Available', 'Modifying') and
               row.get('BusinessStatus') == 'Normal' and row.get('ISP') == 'BGP' and
               row.get('InternetChargeType') == METER and row.get('InstanceChargeType') == 'PostPaid'
               and str(row['Bandwidth']) == str(self.rate * len(group['eips'])),
               'live package is missing or its status, meter or peak differs')
        if row['Status'] == 'Modifying':
            _check(polling, 'shared package is still being modified')
            return None
        return row

    def _address(self, record, group, row=None):
        if row is None:
            row = self._lookup(record)
        _check(row and row.get('BusinessStatus') == 'Normal' and row.get('ISP') == 'BGP'
               and row.get('ChargeType') == 'PostPaid' and row.get('InternetChargeType') == 'PayByTraffic'
               and row.get('BandwidthPackageId') in (None, '', group['id']),
               'live EIP is missing or its status, meter or package differs')
        return row

    @staticmethod
    def _attached(eip, row):
        return row.get('Status') == 'InUse' and row.get('InstanceId') == eip['instance_id']

    @staticmethod
    def _linked(member, eip):
        return (member and member.get('BandwidthPackageIpRelationStatus') == 'BINDED'
                and member.get('IpAddress') == eip['ip'])

    def _limit_ok(self, group, member, row):
        limits = [str(x[CAP_FIELD]) for x in (member, row) if x.get(CAP_FIELD) not in ('', None)]
        # A singleton inherits its package peak. Pairs require positive
        # proof of a secondary limit. A successful Modify response is insufficient.
        secondary = row.get('SecondLimited')
        if len(group['eips']) == 1 and secondary is not True and all(x == '0' for x in limits):
            return secondary is None or secondary is False
        return (secondary is None or secondary is True) and bool(limits) and all(x == str(self.rate) for x in limits)

    def _link_steps(self, group, eip):
        """Yield after journaling each change, before polling its readback."""
        row = self._create(eip, 'AllocateEipAddress', InternetChargeType='PayByTraffic',
                           InstanceChargeType='PostPaid', Bandwidth='1')
        self._address(eip, group, row)
        if row['Status'] == 'Available':
            self._call('AssociateEipAddress', AllocationId=eip['id'], InstanceType='EcsInstance',
                       InstanceId=eip['instance_id'], ClientToken=self._token(eip, 'attach_token'))
            self._save()
            yield
        _wait(lambda: self._attached(eip, self._address(eip, group)), 'EIP attachment incomplete')
        package_id = group['id']
        package = _wait(lambda: self._package(group, polling=True), 'package modification incomplete')
        member = _members(package).get(eip['id'])
        if member is None:
            self._call('AddCommonBandwidthPackageIp', BandwidthPackageId=package_id, IpType='EIP',
                       IpInstanceId=eip['id'], ClientToken=self._token(eip, 'join_token'))
            self._save()
            yield

        def linked(require_limit=False):
            package = self._package(group, polling=True)
            if not package:
                return None
            member = _members(package).get(eip['id'])
            row = self._address(eip, group)
            if (self._linked(member, eip) and self._attached(eip, row) and
                    row.get('BandwidthPackageId') == package_id and
                    (not require_limit or self._limit_ok(group, member, row))):
                return member, row
            return None

        member, row = _wait(linked, 'shared package membership incomplete')
        if len(group['eips']) > 1 and not self._limit_ok(group, member, row):
            self._call('ModifyCommonBandwidthPackageIpBandwidth', BandwidthPackageId=package_id,
                       EipId=eip['id'], Bandwidth=str(self.rate))
            self._save()
            yield
            _wait(lambda: linked(require_limit=True), 'secondary EIP limit missing or contradictory')

    def _check_hosts(self, instances):
        _check(self.ids and len(self.ids) == len(set(self.ids)) == self.plan['maximum_instances']
               and self.ids == sorted(x['InstanceId'] for x in instances),
               'all exact instances required for shared bandwidth')
        expected = {e['instance_id']: e.get('id') for g in self.groups for e in g['eips']}
        for item in instances:
            allocation = (item.get('EipAddress') or {}).get('AllocationId')
            _check(not (item.get('PublicIpAddress') or {}).get('IpAddress') and
                   (not allocation or allocation == expected[item['InstanceId']]),
                   'unexpected public IP or EIP already attached to ECS')

    def ensure(self, instances):
        """Provision after all owned ECS instances are running with no static IP."""
        expiry = datetime.fromisoformat(self.state['expires_at'].replace('Z', '+00:00'))
        _check(self.state.get('closed') is not True and expiry > _now() and
               all(x['Status'] == 'Running' for x in instances), 'open running lease required')
        if self.data is None:
            def resource(name, **fields):
                return dict(name=f'Delugi-{self.run}-{name}', marker='Delugi-' + uuid.uuid4().hex, **fields)
            groups = [resource(f'pkg-{i}', eips=[resource(f'eip-{i}-{j}', instance_id=key)
                                                 for j, key in enumerate(ids)])
                      for i, ids in enumerate(self.layout)]
            self.data = self.state['shared_network'] = dict(
                region=self.region, run_id=self.run, groups=groups, ready=False)
            self._save()
        _check(not self.data.get('closing'), 'shared network is closing')
        self._check_hosts(instances)
        if self.data['ready']:
            return self.verify(instances)

        def configure(group):
            _check(expiry > _now(), 'lease expired during network setup')
            row = self._create(group, 'CreateCommonBandwidthPackage', InternetChargeType=METER,
                               Bandwidth=len(group['eips']) * self.rate)
            pending = not self._package(group, row, polling=True)
            yield
            if pending:
                _wait(lambda: self._package(group, polling=True), 'package modification incomplete')
            for eip in group['eips']:
                yield from self._link_steps(group, eip)

        # First verify that this region accepts both secondary limits. During
        # the remaining packages' propagation waits, advance other packages
        # one step. Keep one RPC in flight, the same lease lock and the live
        # monitor context. An exception stops all further allocations.
        if pooled_policy(self.plan.get('monitored_budget')):
            batches = (self.groups[:1], self.groups[1:])
        else:
            batches = ([group] for group in self.groups)
        for batch in batches:
            for _ in zip_longest(*(configure(group) for group in batch)):
                pass

        def refresh():
            live = self.lease._refresh(verify=False)
            self._check_hosts(live)
            if all((x.get('EipAddress') or {}).get('IpAddress') for x in live):
                return live
            return None

        return self.verify(_wait(refresh, 'ECS has not confirmed its EIPs'))

    def verify(self, instances):
        """Re-read both VPC resources and cross-check ECS before projecting SSH IPs."""
        _check(self.data and not self.data.get('closing'), 'open shared network required')
        self._check_hosts(instances)
        hosts = {item['InstanceId']: item for item in instances}
        addresses = {}
        # DescribeEipAddresses accepts up to 50 comma-separated IDs. A single
        # lookup avoids O(n) cross-region round trips on every host-key poll.
        ids = [e['id'] for g in self.groups for e in g['eips']]
        reply = self._call('DescribeEipAddresses', PageSize=50, AllocationId=','.join(ids))
        rows = reply['EipAddresses']['EipAddress']
        indexed = {row['AllocationId']: row for row in rows}
        _check(reply['TotalCount'] == len(rows) == len(ids) and set(indexed) == set(ids),
               'live EIP set incomplete or ambiguous')
        for group in self.groups:
            members = _members(self._package(group))
            for eip in group['eips']:
                row = indexed[eip['id']]
                self._owned(eip, row)
                self._address(eip, group, row)
                item = hosts[eip['instance_id']]
                binding = item.get('EipAddress') or {}
                member = members.get(eip['id'])
                _check(self._attached(eip, row) and row.get('BandwidthPackageId') == group['id']
                       and str(row.get('BandwidthPackageBandwidth')) == str(self.rate * len(group['eips']))
                       and self._linked(member, eip) and self._limit_ok(group, member, row)
                       and binding.get('AllocationId') == eip['id'] and binding.get('IpAddress') == eip['ip'],
                       'ECS attachment, package membership or per-EIP peak not verified')
                addresses[item['InstanceId']] = eip['ip']
        _check(len(set(addresses.values())) == len(instances), 'nonunique public EIPs')
        projected = [dict(x, PublicIpAddress={'IpAddress': [addresses[x['InstanceId']]]}) for x in instances]
        self.state['instances'] = projected
        self.data.update(ready=True, verified_at=_now().isoformat(), verified_mbps_per_eip=self.rate)
        self._save()
        return projected

    def _recover(self, record):
        if 'create_token' not in record or record.get('released'):
            return False
        row = self._lookup(record)
        if row is None:
            _check(record.get('deleting') or record.get('refused'),
                   'uncertain VPC creation or missing resource, reconcile before closure')
            record['released'] = True
            self._save()
            return False
        if 'id' not in record:
            # A lost create reply may be recovered without dispatching a create.
            # Both the original name AND the private random marker must match.
            if 'instance_id' in record:
                record.update(id=row['AllocationId'], ip=row['IpAddress'])
            else:
                record['id'] = row['BandwidthPackageId']
            self._save()
        return True

    def _delete(self, record, action, **fields):
        record['deleting'] = True
        self._save()
        self._call(action, **fields)
        self._save()
        _wait(lambda: self._lookup(record) is None, 'resource release not yet confirmed')
        record['released'] = True
        self._save()

    def destroy(self):
        """Delete only exact owned IDs, without force, including partial setups."""
        if not self.data or self.data.get('closed'):
            return
        self.data.update(ready=False, closing=True)
        self._save()
        failures = {}
        for index, group in enumerate(self.groups):
            try:
                self._destroy_group(group)
            except Exception as exc:
                # Each group has separate IDs and release intents. A failure
                # here must not strand the other independently billed groups.
                failures[index] = exc
        if failures:
            self.data['cleanup_failed_groups'] = list(failures)
            self._save()
            first = next(iter(failures.values()))
            if len(failures) == 1:
                raise first
            raise RuntimeError(f'shared network cleanup incomplete for groups {list(failures)}') from first
        self.data.pop('cleanup_failed_groups', None)
        self.data['closed'] = True
        self._save()

    def _destroy_group(self, group):
        live = [e for e in group['eips'] if self._recover(e)]
        package = self._recover(group)
        for eip in live:
            row = self._lookup(eip)
            if row['Status'] == 'Releasing' and eip.get('deleting'):
                _wait(lambda: self._lookup(eip) is None, 'EIP release incomplete')
                eip['released'] = True
                self._save()
                continue
            relation = row.get('BandwidthPackageId')
            _check(not relation or (package and relation == group['id']), 'foreign package association')
            if package and (relation or eip['id'] in _members(self._lookup(group))):
                self._call('RemoveCommonBandwidthPackageIp', BandwidthPackageId=group['id'],
                           IpInstanceId=eip['id'], ClientToken=self._token(eip, 'remove_token'))
                self._save()
                _wait(lambda: not self._lookup(eip).get('BandwidthPackageId') and
                      eip['id'] not in _members(self._lookup(group)), 'package removal incomplete')
            row = self._lookup(eip)
            if row.get('InstanceId') and row['Status'] != 'Unassociating':
                self._call('UnassociateEipAddress', AllocationId=eip['id'], InstanceType='EcsInstance',
                           InstanceId=eip['instance_id'], ClientToken=self._token(eip, 'detach_token'))
                self._save()
            _wait(lambda: self._lookup(eip)['Status'] == 'Available', 'EIP disassociation incomplete')
            self._delete(eip, 'ReleaseEipAddress', AllocationId=eip['id'])
        if package:
            _check(not _members(self._lookup(group)), 'refusing to delete a nonempty package')
            self._delete(group, 'DeleteCommonBandwidthPackage', BandwidthPackageId=group['id'], Force='false')
