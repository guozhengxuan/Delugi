"""Read-only China-site Quota Center and VPC checks. Never request an increase.

This command does not import the provisioning controller or make changes. Only
counts and quota metadata leave the SDK, never IPs, resource IDs or signed URLs.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
import time


METER = 'PayByDominantTraffic'
# Quota Center exposes EIPs per package, not the package-count limit.
# https://help.aliyun.com/zh/internet-shared-bandwidth/product-overview/limits
PUBLISHED_REGIONAL_PACKAGES = 10
RETRY_DELAYS = (1, 2)
LOG = logging.getLogger(__name__)


class _InvalidQuota(ValueError):
    """Only use fixed diagnostics here. SDK messages can contain signed requests."""


class _IncompleteQuota(_InvalidQuota):
    """The response did not contain enough evidence to make a decision."""


def _failure(exc):
    if isinstance(exc, _InvalidQuota):
        return str(exc), isinstance(exc, _IncompleteQuota)
    # The synchronous SDK wraps requests I/O failures. Its exception text
    # may include a signed URL. Do not format either exception.
    inner = getattr(exc, 'inner_exception', None) or exc
    if (type(inner).__module__, type(inner).__name__) == ('darabonba.exceptions', 'RetryError'):
        return 'SDK transport error', True
    status = getattr(exc, 'status_code', None)
    code = getattr(exc, 'code', None)
    if isinstance(code, str) and code in ('Throttling', 'Throttling.User', 'Throttling.Api',
                                          'ServiceUnavailable', 'InternalError', 'RequestTimeout'):
        return code, True
    if type(status) is int and 400 <= status < 600:
        return f'HTTP {status}', status in (408, 429, 500, 502, 503, 504)
    if isinstance(exc, (TimeoutError, ConnectionResetError, ConnectionAbortedError)):
        return 'transport timeout or disconnect', True
    if isinstance(exc, json.JSONDecodeError):
        return 'incomplete JSON response', True
    return type(exc).__name__, False


def _read(operation, fetch):
    """Retry only a read. Start a new request (including pagination) each time."""
    attempts = len(RETRY_DELAYS) + 1
    for attempt in range(1, attempts + 1):
        try:
            return fetch()
        except Exception as exc:
            reason, transient = _failure(exc)
            detail = f'{operation}: {reason} (attempt {attempt}/{attempts})'
            if not transient or attempt == attempts:
                raise _InvalidQuota(detail) from None
            delay = RETRY_DELAYS[attempt - 1]
            LOG.warning('Aliyun quota check %s, retrying in %ds', detail, delay)
            time.sleep(delay)


def _body(response):
    data = response.to_map()
    if not isinstance(data, dict) or not isinstance(data.get('body'), dict):
        raise _IncompleteQuota('missing response body')
    return data['body']


def credentials(settings):
    path = Path(settings).expanduser().resolve()
    config = json.loads(path.read_bytes())
    key = Path(config['key']['accesskey']).expanduser()
    return json.loads((path.parent / key).read_bytes()), config['instances']['regions']


def _count(value, field='count'):
    if value is None:
        raise _IncompleteQuota(f'missing {field}')
    if type(value) not in (int, float) or value < 0 or (type(value) is float and not value.is_integer()):
        raise _InvalidQuota(f'invalid {field}')
    return int(value)


class Reader:
    def __init__(self, auth):
        from alibabacloud_tea_openapi.models import Config
        from alibabacloud_quotas20200510.client import Client
        from alibabacloud_quotas20200510 import models

        def connection(region, endpoint):
            return Config(access_key_id=auth['AccessKey ID'], access_key_secret=auth['AccessKey Secret'],
                          region_id=region, endpoint=endpoint, connect_timeout=10000, read_timeout=20000)

        self.connection = connection
        self.quotas = Client(connection('cn-hangzhou', 'quotas.aliyuncs.com'))
        self.models = models

    def quota(self, product, name):
        # Look up the stable name. QuotaActionCode is a different, opaque ID.
        request = self.models.ListProductQuotasRequest(product_code=product, max_results=100)
        seen = set()
        for page in range(1, 21):
            body = _body(self.quotas.list_product_quotas(request))
            if not isinstance(body.get('Quotas'), list):
                raise _IncompleteQuota(f'missing Quotas on page {page}')
            for row in body['Quotas']:
                if not isinstance(row, dict):
                    raise _InvalidQuota('malformed quota row')
                if row.get('QuotaName') == name and not row.get('Dimensions'):
                    if row.get('ProductCode', product) != product:
                        raise _InvalidQuota('unexpected quota product')
                    action = row.get('QuotaActionCode')
                    if not isinstance(action, str) or not action.strip():
                        raise _IncompleteQuota('missing QuotaActionCode')
                    return dict(name=name, action=action, limit=_count(row.get('TotalQuota'), 'TotalQuota'),
                                used=_count(row.get('TotalUsage'), 'TotalUsage'), adjustable=row.get('Adjustable'))
            token = body.get('NextToken')
            if not token:
                raise _IncompleteQuota(f'account quota absent after {page} page(s)')
            if not isinstance(token, str) or token in seen:
                raise _IncompleteQuota(f'invalid pagination cursor on page {page}')
            seen.add(token)
            request.next_token = token
        raise _InvalidQuota('quota pagination exceeded 20 pages')

    def eip_detail(self, listed):
        # After an approved increase the list and individual record can
        # temporarily disagree. Check the same account-wide quota by ID.
        request = self.models.GetProductQuotaRequest(product_code='eip', quota_action_code=listed['action'])
        row = _body(self.quotas.get_product_quota(request)).get('Quota')
        if not isinstance(row, dict) or not row:
            raise _IncompleteQuota('missing EIP quota identity')
        if (row.get('ProductCode') != 'eip' or row.get('QuotaActionCode') != listed['action']
                or row.get('QuotaName') != listed['name'] or row.get('Dimensions')):
            raise _InvalidQuota('unexpected EIP quota identity')
        return dict(limit=_count(row.get('TotalQuota'), 'TotalQuota'), used=_count(row.get('TotalUsage'), 'TotalUsage'))

    def regional(self, region):
        from alibabacloud_vpc20160428.client import Client
        from alibabacloud_vpc20160428 import models as vpc
        client = Client(self.connection(region, f'vpc.{region}.aliyuncs.com'))
        def count(method, request):
            return _count(_body(method(request(region_id=region, page_size=10))).get('TotalCount'), 'TotalCount')

        eips = _read(f'DescribeEipAddresses {region}', lambda: count(
            client.describe_eip_addresses, vpc.DescribeEipAddressesRequest))
        packages = _read(f'DescribeCommonBandwidthPackages {region}', lambda: count(
            client.describe_common_bandwidth_packages, vpc.DescribeCommonBandwidthPackagesRequest))
        # Count all existing packages against the published limit conservatively.
        return dict(eips_present=eips, packages_present=packages)


def check(reader, demand):
    """demand maps each region to additional (EIPs, packages, largest group)."""
    if not demand or any(not re.fullmatch('[a-z][a-z0-9-]{1,31}', r) for r in demand):
        raise ValueError('invalid region selection')
    for addresses, groups, size in demand.values():
        if any(type(i) is not int or i < 0 for i in (addresses, groups, size)) or size not in (1, 2):
            raise ValueError('invalid regional demand')
    eip = _read('ListProductQuotas eip_quota_instances_num',
                lambda: reader.quota('eip', 'eip_quota_instances_num'))
    detail = _read('GetProductQuota eip_quota_instances_num', lambda: reader.eip_detail(eip))
    cbwp = _read('ListProductQuotas cbwp_quota_eip_num',
                 lambda: reader.quota('cbwp', 'cbwp_quota_eip_num'))
    regions, blockers = {}, []
    with ThreadPoolExecutor(max_workers=min(4, len(demand))) as pool:
        for region, actual in zip(demand, pool.map(reader.regional, demand)):
            addresses, groups, size = demand[region]
            regions[region] = dict(**actual, additional_eips=addresses, additional_packages=groups,
                                   published_package_limit=PUBLISHED_REGIONAL_PACKAGES,
                                   package_count_quota_verified=False)
            if actual['packages_present'] + groups > PUBLISHED_REGIONAL_PACKAGES:
                blockers.append(f'{region} exceeds the published regional package count')
            if size > cbwp['limit']:
                blockers.append(f'{region} requires more EIPs per package than allowed')
    required = sum(x[0] for x in demand.values())
    available = max(0, min(eip['limit'], detail['limit']) - max(eip['used'], detail['used']))
    if required > available:
        if (eip['limit'], eip['used']) != (detail['limit'], detail['used']):
            blockers.append('EIP quota readings differ, check ListProductQuotas and GetProductQuota')
        blockers.append(f'account needs {required} additional EIPs, {available} free, short by {required-available}')
    return dict(checked_at=datetime.now(timezone.utc).isoformat(), eip=eip, eips_per_package=cbwp,
                eip_detail=detail, eip_available_conservative=available,
                additional_eips=required, regions=regions, blockers=blockers, passed=not blockers)


def inspect(settings, demand):
    try:
        auth, regions = credentials(settings)
        if not set(demand) <= set(regions):
            raise ValueError('region outside saved Loom configuration')
        return check(Reader(auth), demand)
    except _InvalidQuota as exc:
        raise RuntimeError(f'cannot confirm Aliyun bandwidth quotas for {", ".join(demand)}: {exc}') from None
    except Exception as exc:
        reason, _ = _failure(exc)
        raise RuntimeError(f'cannot confirm Aliyun bandwidth quotas ({reason})') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--settings', required=True, help='path to Loom settings')
    parser.add_argument('--region', action='append', required=True, metavar='REGION=NODES')
    parser.add_argument('--eips-per-package', choices=(1, 2), type=int, default=2)
    args = parser.parse_args()
    demand = {}
    for pair in args.region:
        region, _, n = pair.partition('=')
        if region in demand or not n.isdecimal() or not 1 <= int(n) <= 50:
            parser.error('distinct REGION=NODES entries with 1 to 50 nodes required')
        size = min(int(n), args.eips_per_package)
        demand[region] = (int(n), (int(n)+size-1)//size, size)
    try:
        report = inspect(args.settings, demand)
    except RuntimeError as exc:
        parser.exit(1, str(exc)+'\n')
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
