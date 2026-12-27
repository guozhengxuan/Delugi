#!/usr/bin/env python3
"""Bounded, explicitly named Alibaba lease. Credentials remain controller-local.

Use only after the user supplies a spending/scale authorization. A saved request
token is reused after an uncertain create result; never substitute a new token.
Cleanup verifies live ownership tags and deletes exact saved IDs only.
"""
import argparse
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
import fcntl
from functools import wraps
import ipaddress
import json
import math
import os
import re
from pathlib import Path
import uuid

from alibaba_bandwidth_quotas import METER
import aliyun_policy


# Only the supervised Fabric worker can open a monitored lease. A saved
# template or a dead worker's files must never authorize a standalone launch.
budget_monitor = ContextVar('budget_monitor', default=None)

# One shared, monitored envelope across the five regions. Regional
# reservations are ledger shares. The worker also meters the combined cost
# of all hosts. Ordinary launches still require the full traffic reserve.
POOLED_LAYOUTS = {31: (6, 6, 6, 6, 7), 50: (10,) * 5}
SHARED_RATES_MBPS = (500, 1000)
N50_POLICY = {'stop_fen': 33_500, 'stop_seconds': 2400}
# Separate opt-in so saved 40-minute authorizations retain their exact clock.
N31_EXTENDED_POLICY = dict(N50_POLICY, stop_seconds=3300)
N50_CEILING_FEN = 35_000
# Only the six scheduled counterpart trials may use this larger envelope.
# Keep the same 55-minute deadline and CNY 15 cleanup allowance.
N31_SIX_CEILING_FEN = 50_000
N31_SIX_POLICY = {'stop_fen': N31_SIX_CEILING_FEN - 1_500, 'stop_seconds': 3300}
# The six missing cells use a separate authorization on the closed series.
# Bind the ordered workload, including the protocol profiles, and retain
# CNY 182.42 of headroom before the independent stop.
N31_MISSING_SIX_CEILING_FEN = 60_000
N31_MISSING_SIX_POLICY = {'stop_fen': N31_MISSING_SIX_CEILING_FEN - 1_500, 'stop_seconds': 3300}
N31_MISSING_SIX_MAX_OPENING_FEN = N31_MISSING_SIX_POLICY['stop_fen'] - 18_242
N31_MISSING_SIX_PLAN_SHA256 = 'b4654ef6dd2930355e58d72a8b30cefc137820ef7ae5fb944b8e03bd9f1327af'
REGIONAL_TRAFFIC_CNY = {'eu-west-1': 0.50, 'eu-central-1': 0.50, 'ap-southeast-1': 0.75,
                        'ap-northeast-1': 0.70, 'ap-northeast-2': 0.80}


def pooled_policy(policy, nodes=None):
    """Check a regional policy, or its eligibility for a complete fleet."""
    if aliyun_policy.valid(policy, nodes):
        return True
    if not isinstance(policy, dict) or any(type(v) is not int for v in policy.values()):
        return False
    if policy in (N31_EXTENDED_POLICY, N31_SIX_POLICY, N31_MISSING_SIX_POLICY):
        return nodes in (None, 31)
    return policy == N50_POLICY and (nodes is None or nodes in POOLED_LAYOUTS)


def require_monitor(plan):
    if 'monitored_budget' in plan:
        check = budget_monitor.get()
        if check is None or check(plan) is not True:
            raise ValueError('a live traffic and time monitor is required')


def utcnow():
    return datetime.now(timezone.utc)


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.pending.json')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


@contextmanager
def lease_lock(path):
    """Serialize every state transition, including uncertain provider calls.

    Resolve aliases before deriving the lock name. A second process fails
    promptly instead of loading stale caps/tokens while an action is active.
    The lock file remains in place: unlinking it would split concurrent locks.
    """
    path = Path(path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path) + '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('another lease action is running; retry after it completes') from error
        yield
    finally:
        os.close(descriptor)


def serialized_action(method):
    @wraps(method)
    def locked(self, *args, **kwargs):
        with lease_lock(self.path):
            state = json.loads(self.path.read_text())
            plan = validate_plan(state['plan'])
            if plan != self.plan:
                raise ValueError('lease plan changed after client initialization; reopen the reviewed lease')
            self.state = state
            return method(self, *args, **kwargs)
    return locked


def shared(plan):
    return plan.get('internet_charge_type') == METER


def ecs_network(plan):
    """RunInstances and DescribePrice use the ECS meter, never the package meter."""
    return dict(internet_charge_type='PayByBandwidth',
                internet_max_bandwidth_out=0 if shared(plan) else plan['internet_max_bandwidth_out'])


def _shared_budget(plan):
    from decimal import Decimal
    options = plan.get('shared_bandwidth')
    if (not isinstance(options, dict)
            or set(options) != {'eips_per_package', 'cny_per_gb', 'traffic_budget_cny'}
            or type(options['eips_per_package']) is not int or options['eips_per_package'] not in (1, 2)):
        raise ValueError('shared bandwidth needs one or two EIPs per package and explicit traffic pricing')
    # Reserve at least the larger of China-site BGP tier-one and legacy
    # dominant-traffic prices. No assumption about CDT migration or free GB.
    minimum = REGIONAL_TRAFFIC_CNY.get(plan.get('region'))
    if (minimum is None or any(type(options[k]) not in (int, float) or not math.isfinite(options[k])
                               for k in ('cny_per_gb', 'traffic_budget_cny'))
            or options['cny_per_gb'] < minimum or not 0 < options['traffic_budget_cny'] <= 1_000_000):
        raise ValueError('missing reviewed regional CNY price or traffic reservation')
    if 'monitored_budget' in plan:
        policy = plan['monitored_budget']
        if (not isinstance(policy, dict) or any(type(v) is not int for v in policy.values())
                or plan['lifetime_hours'] != 1 or options['cny_per_gb'] > 0.80):
            raise ValueError('invalid one-hour monitored traffic policy')
        if pooled_policy(policy):
            # Regional shares of the authorization. Keep the original CNY 70
            # shares except for the two separately bound six-trial runs.
            allocation = {'ecs.g9i.xlarge': (19, 51, 1.85),
                          'ecs.g9i.2xlarge': (39, 31, 3.85)}.get(plan.get('instance_type'))
            if policy in (N31_SIX_POLICY, N31_MISSING_SIX_POLICY):
                if plan.get('instance_type') != 'ecs.g9i.2xlarge' or plan['internet_max_bandwidth_out'] != 1000:
                    raise ValueError('six-trial lease requires 8 vCPUs and 1000 Mbps')
                if (policy == N31_MISSING_SIX_POLICY and plan['maximum_instances'] !=
                        (7 if plan['region'] == 'eu-central-1' else 6)):
                    raise ValueError('missing-six lease requires seven in Frankfurt and six elsewhere')
                allocation = (39, 81 if policy == N31_MISSING_SIX_POLICY else 61, 3.85)
            if aliyun_policy.valid(policy):
                allocation = aliyun_policy.allocation(policy, plan['region'], plan.get('instance_type'))
            if (not any(pooled_policy(policy, n) and plan['maximum_instances'] in sizes
                        for n, sizes in POOLED_LAYOUTS.items())
                    or options['eips_per_package'] != 2
                    or allocation is None or plan.get('system_disk_gib') != 200
                    or (plan['budget_cny'], options['traffic_budget_cny']) != allocation[:2]
                    or plan['cost_margin_cny'] < 0.50 or plan['hourly_quote_cny'] > allocation[2]):
                raise ValueError('invalid pooled monitored regional allocation')
            return
        # Four reservations of at least 825 fen cover 30 GB at 80 fen/GB
        # plus 900 fen for sampling lag and teardown. This is NOT a hard cap.
        if (policy != {'stop_bytes': 30_000_000_000, 'stop_seconds': 3300}
                or plan['maximum_instances'] != 1 or options['eips_per_package'] != 1
                or options['traffic_budget_cny'] < 8.25):
            raise ValueError('invalid one-hour monitored traffic policy')
        return
    # Convert the selected Mbps to decimal GB per hour per direction.
    # Each package is billed on the larger direction. Include setup, probe,
    # idle, trials, drain and collection through the entire lease, not just TPS windows.
    full = (Decimal('0.45') * plan['internet_max_bandwidth_out']
            * plan['maximum_instances'] * Decimal(str(plan['lifetime_hours']))
            * Decimal(str(options['cny_per_gb'])))
    if Decimal(str(options['traffic_budget_cny'])) < full:
        raise ValueError('traffic reservation must cover full-rate dominant traffic over the entire lease')


def reservation_fen(plan):
    from decimal import Decimal, ROUND_CEILING
    amount = Decimal(str(plan['budget_cny']))
    if shared(plan):
        amount += Decimal(str(plan['shared_bandwidth']['traffic_budget_cny']))
    return int((amount * 100).to_integral_value(rounding=ROUND_CEILING))


def validate_plan(plan):
    if not all(type(plan.get(k)) in (int, float) and math.isfinite(plan[k]) for k in
               ('lifetime_hours', 'budget_cny', 'hourly_quote_cny', 'cost_margin_cny')):
        raise ValueError('finite numeric budget limits required')
    configurable = plan.get('profile') == 'configured-evaluation-v1'
    compact = plan.get('profile') == 'compact-n10-n50-v1'
    wan = plan.get('profile') == 'wan-n4-verification-v1'
    if plan.get('profile') not in (None, 'compact-n10-n50-v1', 'wan-n4-verification-v1', 'configured-evaluation-v1'):
        raise ValueError('unknown lease profile')
    if (plan.get('schema') != 1 or type(plan.get('maximum_instances')) is not int
            or not 1 <= plan['maximum_instances'] <= (50 if compact or configurable else 31)):
        raise ValueError('explicit instance count exceeds the selected lease profile')
    if compact or wan or configurable:
        import campaign_budget
        if compact and (plan['maximum_instances'] not in (4, 10, 50) or not 0 < plan['lifetime_hours'] <= 3):
            raise ValueError('compact leases permit 4/10/50 validators and at most three hours')
        if wan and (plan['maximum_instances'] != 1 or not 0 < plan['lifetime_hours'] <= 6):
            raise ValueError('WAN verification permits one host per regional lease for at most six hours')
        budget = plan.get('campaign_budget')
        if not isinstance(budget, dict) or set(budget) != {'path', 'authorization_sha256'}:
            raise ValueError('compact leases require a persistent aggregate budget')
        if not isinstance(budget['path'], str) or not Path(budget['path']).is_absolute():
            raise ValueError('aggregate budget needs an absolute private ledger path')
        campaign_budget.identity(budget['authorization_sha256'])
    if not all(type(plan.get(k)) in (int, float) and math.isfinite(plan[k]) for k in
               ('lifetime_hours', 'budget_cny', 'hourly_quote_cny', 'cost_margin_cny')):
        raise ValueError('finite numeric budget limits required')
    if not 0 < plan['lifetime_hours'] <= 7 or not 0 < plan['budget_cny'] <= 500:
        raise ValueError('positive budget at most CNY500 and at most seven-hour lease required')
    if plan['hourly_quote_cny'] <= 0 or not 0 < plan['cost_margin_cny'] < plan['budget_cny']:
        raise ValueError('positive live quote and cost margin required')
    bandwidth = 20 if wan else 5
    selected_bandwidth=plan.get('internet_max_bandwidth_out')
    if shared(plan):
        if not configurable or type(selected_bandwidth) is not int or selected_bandwidth not in SHARED_RATES_MBPS:
            raise ValueError('shared bandwidth requires configured-evaluation-v1 at 500 or 1000 Mbps')
        _shared_budget(plan)
    elif ('monitored_budget' in plan or 'shared_bandwidth' in plan or plan.get('internet_charge_type') != 'PayByBandwidth'
          or type(selected_bandwidth) is not int
          or not (1 <= selected_bandwidth <= 100 if configurable else selected_bandwidth == bandwidth)):
        raise ValueError('fixed PayByBandwidth egress must match the selected profile (configured range 1..100 Mbps)')
    maximum_compute = plan['maximum_instances'] * plan['lifetime_hours'] * plan['hourly_quote_cny']
    if maximum_compute + plan['cost_margin_cny'] > plan['budget_cny']:
        raise ValueError('worst-case instance/disk/fixed-bandwidth quote exceeds budget after margin')
    controller = ipaddress.ip_network(plan['controller_cidr'])
    if controller.version != 4 or controller.prefixlen != 32:
        raise ValueError('SSH must be restricted to the controller IPv4 /32')
    if configurable:
        if not isinstance(plan.get('instance_type'),str) or not re.fullmatch(r'ecs\.[A-Za-z0-9.-]+',plan['instance_type']):raise ValueError('explicit ECS instance type required')
        if type(plan.get('system_disk_gib')) is not int or not 20<=plan['system_disk_gib']<=2048:raise ValueError('disk size must be20..2048GiB')
    elif plan['instance_type'] != 'ecs.g9i.xlarge' or plan['system_disk_gib'] != 200:
        raise ValueError('this reviewed profile requires Loom type and quoted 200 GiB ESSD')
    if 'peer_port_ranges' in plan:
        ports=plan['peer_port_ranges']
        if not isinstance(ports,list) or not ports or len(ports)>20:raise ValueError('bounded peer port ranges required')
        for value in ports:
            if not isinstance(value,str) or not re.fullmatch(r'[0-9]+/[0-9]+',value):raise ValueError('invalid peer port range')
            low,high=map(int,value.split('/'))
            if not 1024<=low<=high<=65535:raise ValueError('peer port range outside1024..65535')
    if not plan.get('user_authorization'):
        raise ValueError('user spending authorization must be recorded before provisioning')
    return plan


def owned_instances(items, run_id, expected_ids):
    expected_ids = set(expected_ids)
    for item in items:
        tags = {tag['TagKey']: tag['TagValue'] for tag in item.get('Tags', {}).get('Tag', [])}
        if item['InstanceId'] not in expected_ids or tags.get('DelugiRun') != run_id:
            raise ValueError('live instance ownership does not match exact lease IDs')
    return items


def owned_security_group(items, run_id, expected_id):
    if len(items) != 1:
        raise ValueError('exact saved security group is missing or ambiguous; reconcile before cleanup')
    item = items[0]
    tags = {tag['TagKey']: tag['TagValue'] for tag in item.get('Tags', {}).get('Tag', [])}
    if (item.get('SecurityGroupId') != expected_id or item.get('SecurityGroupName') != 'Delugi-' + run_id
            or tags.get('DelugiRun') != run_id):
        raise ValueError('security-group live ownership does not match saved ID and run tag')
    return item


class Lease:
    def __init__(self, path):
        from alibabacloud_ecs20140526.client import Client
        from alibabacloud_ecs20140526 import models
        from alibabacloud_tea_openapi.models import Config
        from alibabacloud_tea_util.models import RuntimeOptions
        self.path, self.models, self.options = Path(path).expanduser().resolve(), models, RuntimeOptions()
        self.state = json.loads(self.path.read_text())
        self.plan = validate_plan(self.state['plan'])
        settings_path = Path(self.plan['settings']).expanduser()
        settings = json.loads(settings_path.read_text())
        if (self.plan['region'] not in settings['instances']['regions'] or
                self.plan['instance_type'] != settings['instances']['type'] or
                self.plan['key_pair'] != settings['key']['name']):
            raise ValueError('lease differs from selected Loom cloud settings')
        credentials_path = Path(settings['key']['accesskey']).expanduser()
        if not credentials_path.is_absolute():
            credentials_path = settings_path.parent / credentials_path
        credentials = json.loads(credentials_path.read_text())
        self.client = Client(Config(access_key_id=credentials['AccessKey ID'],
            access_key_secret=credentials['AccessKey Secret'], region_id=self.plan['region'],
            endpoint=f"ecs.{self.plan['region']}.aliyuncs.com", read_timeout=20000, connect_timeout=20000))
        if shared(self.plan):
            import alibaba_shared
            self.vpc = alibaba_shared.client(credentials, self.plan['region'])

    def call(self, method, request):
        response = getattr(self.client, method + '_with_options')(request, self.options).to_map()['body']
        self.state.setdefault('requests', []).append({'operation': method, 'at': utcnow().isoformat(),
                                                     'request_id': response.get('RequestId')})
        save(self.path, self.state)
        return response

    def _verify_fresh_price(self):
        """Price check precedes resource creation; it is not a billing-account cap."""
        m, p = self.models, self.plan
        response = self.call('describe_price', m.DescribePriceRequest(
            region_id=p['region'], image_id=p['image_id'], instance_type=p['instance_type'],
            resource_type='instance', price_unit='Hour', period=1, amount=1,
            instance_network_type='vpc', **ecs_network(p),
            system_disk=m.DescribePriceRequestSystemDisk(category='cloud_essd', size=p['system_disk_gib'])))
        price = response.get('PriceInfo', {}).get('Price', {})
        trade = price.get('TradePrice')
        accepted = (price.get('Currency') == 'CNY' and type(trade) in (int, float)
                    and math.isfinite(trade) and 0 <= trade <= p['hourly_quote_cny'])
        self.state['latest_price_check'] = {'at': utcnow().isoformat(), 'price': price,
                                          'authorized_hourly_quote_cny': p['hourly_quote_cny'],
                                          'accepted': accepted}
        save(self.path, self.state)
        if not accepted:
            raise ValueError('fresh full-profile hourly quote is missing, non-CNY, or above the authorized bound')

    def _reserve_campaign(self, amount):
        """Reserve the entire fixed-size lease before any potentially paid call.

        Compact leases use one idempotent instance batch. A timeout keeps the
        reservation; an identical provider token may recover the original batch.
        Destroying instances never releases money before bill reconciliation.
        """
        if self.plan.get('profile') not in ('compact-n10-n50-v1', 'wan-n4-verification-v1', 'configured-evaluation-v1'):
            return None
        import campaign_budget
        if amount != self.plan['maximum_instances']:
            raise ValueError('compact lease launches its fixed committee in one batch')
        selected = self.plan['campaign_budget']
        ledger = campaign_budget.Ledger(selected['path'])
        with ledger.locked():
            state = ledger._load()
            if state['authorization_sha256'] != selected['authorization_sha256']:
                raise ValueError('aggregate budget authorization changed')
        upper = reservation_fen(self.plan)
        run = self.state['run_id']
        snapshot = ledger.reserve(run, upper, campaign_budget.digest(self.plan))
        status = snapshot['leases'][run]['status']
        if status == 'reserved':
            ledger.dispatch(run)
        elif status != 'dispatching':
            raise ValueError('campaign lease already active or closed; reconcile existing resources')
        return ledger

    @serialized_action
    def launch(self, amount):
        require_monitor(self.plan)
        if type(amount) is not int or amount <= 0:
            raise ValueError('positive instance count required')
        if self.state.get('closed'):
            raise ValueError('closed lease cannot be reopened')
        batches = self.state.setdefault('batches', [])
        pending = [batch for batch in batches if 'ids' not in batch]
        if pending:
            if len(pending) != 1 or pending[0]['amount'] != amount:
                raise ValueError('resolve the original uncertain create request before another launch')
            batch = pending[0]
        else:
            if sum(batch['amount'] for batch in batches) + amount > self.plan['maximum_instances']:
                raise ValueError('lease instance cap reached')
            batch = {'amount': amount, 'client_token': str(uuid.uuid4())}
        if 'expires_at' not in self.state:
            self.state['expires_at'] = (utcnow() + timedelta(hours=self.plan['lifetime_hours'])).strftime('%Y-%m-%dT%H:%M:%SZ')
        expiry = datetime.fromisoformat(self.state['expires_at'].replace('Z', '+00:00'))
        if expiry - utcnow() < timedelta(minutes=35):
            raise ValueError('insufficient lease time left to safely launch')
        if shared(self.plan) and not pending:
            # Guard standalone regional launches as well as the fleet-wide
            # check. A replay of the original token must still recover lost IDs.
            import alibaba_bandwidth_quotas
            k = min(amount, self.plan['shared_bandwidth']['eips_per_package'])
            report = alibaba_bandwidth_quotas.inspect(
                self.plan['settings'], {self.plan['region']: (amount, (amount+k-1)//k, k)})
            self.state['bandwidth_quota'] = report
            save(self.path, self.state)
            if not report['passed']:
                raise ValueError(', '.join(report['blockers']))
        self._verify_fresh_price()
        require_monitor(self.plan)
        budget_ledger = self._reserve_campaign(amount)
        m, p, run = self.models, self.plan, self.state['run_id']
        if 'security_group' not in self.state:
            # Save exact intent and token before mutation. After an uncertain
            # result, only an identical request with this token may be retried.
            if self.state.get('security_group_pending') and not self.state.get('security_group_client_token'):
                raise ValueError('reconcile uncertain legacy security-group creation by its saved unique name')
            self.state['security_group_pending'] = 'Delugi-' + run
            self.state.setdefault('security_group_client_token', str(uuid.uuid4()))
            save(self.path, self.state)
            response = self.call('create_security_group', m.CreateSecurityGroupRequest(
                region_id=p['region'], vpc_id=p['vpc_id'], security_group_name='Delugi-' + run,
                description='Owned temporary Delugi evaluation lease ' + run,
                client_token=self.state['security_group_client_token'],
                tag=[m.CreateSecurityGroupRequestTag(key='DelugiRun', value=run),
                     m.CreateSecurityGroupRequestTag(key='Purpose', value='evaluation-migration')]))
            self.state['security_group'] = response['SecurityGroupId']
            save(self.path, self.state)
        group = self.state['security_group']
        if not self.state.get('inner_policy_drop'):
            # Alibaba rejects a rule whose source group is the destination
            # group. Disable implicit intra-group access, then authorize the
            # exact private /32 peers after their addresses are allocated.
            self.call('modify_security_group_policy', m.ModifySecurityGroupPolicyRequest(
                region_id=p['region'], security_group_id=group, inner_access_policy='Drop'))
            self.state['inner_policy_drop'] = True
            save(self.path,self.state)
        if not self.state.get('rules_installed'):
            self.call('authorize_security_group', m.AuthorizeSecurityGroupRequest(
                region_id=p['region'], security_group_id=group, permissions=[
                    m.AuthorizeSecurityGroupRequestPermissions(ip_protocol='TCP', port_range='22/22',
                        source_cidr_ip=p['controller_cidr'], description='Delugi controller SSH'),
                ]))
            self.state['rules_installed'] = True
        require_monitor(self.plan)
        if not pending:
            batches.append(batch)
        save(self.path, self.state)
        response = self.call('run_instances', m.RunInstancesRequest(
            region_id=p['region'], image_id=p['image_id'], instance_type=p['instance_type'],
            v_switch_id=p['vswitch_id'], security_group_id=group, key_pair_name=p['key_pair'],
            instance_charge_type='PostPaid', **ecs_network(p),
            system_disk=m.RunInstancesRequestSystemDisk(category='cloud_essd', size=p['system_disk_gib']),
            amount=amount, min_amount=amount, client_token=batch['client_token'],
            auto_release_time=self.state['expires_at'], instance_name='Delugi-' + run,
            tag=[m.RunInstancesRequestTag(key='DelugiRun', value=run),
                 m.RunInstancesRequestTag(key='Purpose', value='evaluation-migration')]))
        batch['ids'] = response['InstanceIdSets']['InstanceIdSet']
        save(self.path, self.state)
        if len(batch['ids']) != amount:
            raise RuntimeError('provider returned unexpected instance count; retain state and reconcile')
        if budget_ledger is not None:
            budget_ledger.launched(run, batch['ids'])
        return {'ids': batch['ids'], 'expires_at': self.state['expires_at']}

    def _refresh(self, *, verify=True):
        ids = [item for batch in self.state.get('batches', []) for item in batch.get('ids', [])]
        if not ids:
            return []
        # Recover a crash between saving RunInstances IDs and updating the
        # aggregate ledger. This never releases a reservation or creates a lease.
        if self.plan.get('profile') in ('compact-n10-n50-v1', 'wan-n4-verification-v1', 'configured-evaluation-v1'):
            import campaign_budget
            selected = self.plan['campaign_budget']
            ledger = campaign_budget.Ledger(selected['path'])
            with ledger.locked():
                state = ledger._load()
                if state['authorization_sha256'] != selected['authorization_sha256']:
                    raise ValueError('aggregate budget authorization changed')
                reservation = state['leases'][self.state['run_id']]
                status = reservation['status']
            if status == 'dispatching':
                ledger.launched(self.state['run_id'], ids)
        response = self.call('describe_instances', self.models.DescribeInstancesRequest(
            region_id=self.plan['region'], instance_ids=json.dumps(ids), page_size=100))
        instances = owned_instances(response['Instances']['Instance'], self.state['run_id'], ids)
        rows = [{k: item.get(k) for k in ('InstanceId', 'Status', 'PublicIpAddress',
            'EipAddress', 'InternetChargeType', 'InternetMaxBandwidthIn', 'InternetMaxBandwidthOut',
            'VpcAttributes', 'Cpu', 'Memory', 'ZoneId', 'CreationTime', 'AutoReleaseTime', 'Tags')}
            for item in instances]
        if verify and shared(self.plan) and self.state.get('shared_network', {}).get('ready'):
            import alibaba_shared
            return alibaba_shared.Network(self).verify(rows)
        self.state['instances'] = rows
        save(self.path, self.state)
        return self.state['instances']

    @serialized_action
    def attach_network(self):
        require_monitor(self.plan)
        if not shared(self.plan):
            raise ValueError('a shared bandwidth lease is required')
        import alibaba_shared
        return alibaba_shared.Network(self).ensure(self._refresh(verify=False))

    @serialized_action
    def refresh(self):
        return self._refresh()

    @serialized_action
    def peers(self):
        if not self.state.get('inner_policy_drop') or not self.state.get('security_group'):
            raise ValueError('owned isolated security group required before peer authorization')
        if any('ids' not in batch for batch in self.state.get('batches',[])):
            raise ValueError('resolve uncertain creation before peer authorization')
        expected={i for b in self.state.get('batches',[]) for i in b.get('ids',[])}
        instances=self._refresh()
        if not expected or {i['InstanceId'] for i in instances}!=expected:
            raise ValueError('every saved owned instance must exist before peer authorization')
        addresses=[]
        networks=[ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
        for item in instances:
            vpc=item.get('VpcAttributes',{})
            ips=vpc.get('PrivateIpAddress',{}).get('IpAddress',[])
            if vpc.get('VpcId')!=self.plan['vpc_id'] or len(ips)!=1:
                raise ValueError('owned instance must have one private address in the planned VPC')
            ip=ipaddress.ip_address(ips[0])
            if ip.version!=4 or not any(ip in network for network in networks):
                raise ValueError('private RFC1918 peer address required')
            addresses.append(str(ip))
        addresses=sorted(addresses)
        if len(set(addresses))!=len(addresses):raise ValueError('distinct private peer addresses required')
        port_ranges = (['1500/1599','8000/8099','9000/9299']
                       if self.plan.get('profile')=='compact-n10-n50-v1' else ['8000/8099'])
        port_ranges=self.plan.get('peer_port_ranges',port_ranges)
        old=self.state.get('peer_ips')
        if old is not None and old!=addresses:
            raise ValueError('peer placement changed; reconcile existing firewall rules explicitly')
        if old is not None and self.state.get('peer_port_ranges',['8000/8099'])!=port_ranges:
            raise ValueError('peer port profile changed; reconcile existing firewall rules explicitly')
        if old is None:
            permissions=[
                    self.models.AuthorizeSecurityGroupRequestPermissions(ip_protocol='TCP',port_range=ports,
                        source_cidr_ip=ip+'/32',description='Delugi exact private peer') for ip in addresses for ports in port_ranges]
            # AuthorizeSecurityGroup accepts at most100 permissions per request.
            # Identical existing rules are successful no-ops, so an uncertain
            # batch can be replayed without broadening any address/port scope.
            for offset in range(0,len(permissions),100):
                self.call('authorize_security_group',self.models.AuthorizeSecurityGroupRequest(
                    region_id=self.plan['region'],security_group_id=self.state['security_group'],permissions=permissions[offset:offset+100]))
            self.state['peer_ips']=addresses;self.state['peer_port_ranges']=port_ranges;save(self.path,self.state)
        return {'peer_ips':addresses,'port_range':port_ranges[0] if len(port_ranges)==1 else None,
                'port_ranges':port_ranges,'implicit_intra_group_access':'Drop'}

    @serialized_action
    def start(self):
        if 'monitored_budget' in self.plan:
            raise ValueError('monitored leases cannot be restarted')
        if self.state.get('closed') or not self.state.get('expires_at'):
            raise ValueError('an open launched lease is required')
        if datetime.fromisoformat(self.state['expires_at'].replace('Z', '+00:00')) <= utcnow():
            raise ValueError('expired lease cannot be restarted')
        if any('ids' not in batch for batch in self.state.get('batches', [])):
            raise ValueError('resolve uncertain instance creation before start')
        instances = self._refresh()
        ids = [item['InstanceId'] for item in instances if item['Status'] == 'Stopped']
        if ids:
            self._verify_fresh_price()
            self.call('start_instances', self.models.StartInstancesRequest(
                region_id=self.plan['region'], instance_id=ids, batch_optimization='AllTogether'))
        return {'start_requested': ids, 'expires_at': self.state['expires_at'],
                'next': 'refresh; restart does not extend the lease'}

    @serialized_action
    def stop(self):
        if any('ids' not in batch for batch in self.state.get('batches', [])):
            raise ValueError('resolve uncertain instance creation before stop')
        instances = self._refresh()
        ids = [item['InstanceId'] for item in instances if item['Status'] == 'Running']
        if ids:
            self.call('stop_instances', self.models.StopInstancesRequest(
                region_id=self.plan['region'], instance_id=ids, force_stop=False,
                stopped_mode='KeepCharging', batch_optimization='AllTogether'))
        return {'stop_requested': ids, 'billing': 'KeepCharging preserves addresses; delete to release resources',
                'next': 'refresh; stop does not delete disks or extend the lease'}

    @serialized_action
    def destroy(self):
        if self.state.get('security_group_pending') and not self.state.get('security_group'):
            raise ValueError('resolve uncertain security-group creation before cleanup; lease remains open')
        if any('ids' not in batch for batch in self.state.get('batches', [])):
            raise ValueError('resolve uncertain create result before cleanup')
        if self.state.get('closed'):
            return {'closed': True}
        if shared(self.plan):
            # An expired ECS or a partial attachment must not strand charged
            # standalone resources. Verify their ownership independently.
            if self.state.get('shared_network'):
                import alibaba_shared
                alibaba_shared.Network(self).destroy()
            instances = self._refresh(verify=False)
        else:
            instances = self._refresh()
        if instances:
            request = self.models.DeleteInstancesRequest(region_id=self.plan['region'],
                instance_id=[item['InstanceId'] for item in instances], force=True)
            try:
                self.call('delete_instances', request)
            except Exception as error:
                # ECS can report Running before it allows deletion. Leave the
                # lease open for the bounded polling loop to recheck ownership.
                status = getattr(error, 'status_code', None)
                if status is None:
                    status = getattr(error, 'statusCode', None)
                if status != 403 or getattr(error, 'code', None) != 'IncorrectInstanceStatus.Initializing':
                    raise
                return {'deletion_requested': 0, 'initializing': len(instances),
                        'next': 'retry destroy after ECS initialization'}
            return {'deletion_requested': len(instances), 'next': 'refresh and destroy again after instance deletion completes'}
        group = self.state.get('security_group')
        if group and not self.state.get('group_deleted'):
            response = self.call('describe_security_groups', self.models.DescribeSecurityGroupsRequest(
                region_id=self.plan['region'], security_group_id=group, page_size=10))
            groups = response['SecurityGroups']['SecurityGroup']
            if groups or not self.state.get('group_delete_requested'):
                owned_security_group(groups, self.state['run_id'], group)
                self.state['group_delete_requested'] = True
                save(self.path, self.state)
                self.call('delete_security_group', self.models.DeleteSecurityGroupRequest(
                    region_id=self.plan['region'], security_group_id=group))
            self.state['group_deleted'] = True
        self.state['closed'] = True
        save(self.path, self.state)
        return {'closed': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('initialize', 'launch', 'refresh', 'peers', 'start', 'stop', 'destroy'))
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--plan', type=Path)
    parser.add_argument('--amount', type=int)
    args = parser.parse_args()
    if args.action == 'initialize':
        with lease_lock(args.state):
            if args.state.exists() or args.plan is None:
                raise ValueError('new state path and reviewed plan required')
            state = {'run_id': uuid.uuid4().hex[:16], 'plan': validate_plan(json.loads(args.plan.read_text()))}
            save(args.state, state)
            result = {'run_id': state['run_id'], 'status': 'prepared; no resources created'}
    else:
        lease = Lease(args.state)
        result = lease.launch(args.amount) if args.action == 'launch' else getattr(lease, args.action)()
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Never serialize provider requests or credential-bearing exception data.
        print(json.dumps({'error_type': type(error).__name__, 'error_code': getattr(error, 'code', None),
                          'message': str(error) if isinstance(error, ValueError) else 'operation failed; saved state retained'}))
        raise SystemExit(1)
