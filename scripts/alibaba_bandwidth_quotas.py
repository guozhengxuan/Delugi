"""Read-only China-site Quota Center and VPC checks. Never request an increase.

This command does not import the provisioning controller or make changes. Only
counts and quota metadata leave the SDK, never IPs, resource IDs or signed URLs.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re


METER = 'PayByDominantTraffic'
# Quota Center exposes EIPs per package, not the package-count limit.
# https://help.aliyun.com/zh/internet-shared-bandwidth/product-overview/limits
PUBLISHED_REGIONAL_PACKAGES = 10


def credentials(settings):
    path = Path(settings).expanduser().resolve()
    config = json.loads(path.read_bytes())
    key = Path(config['key']['accesskey']).expanduser()
    return json.loads((path.parent / key).read_bytes()), config['instances']['regions']


def _count(value):
    if type(value) not in (int, float) or value < 0 or not float(value).is_integer():
        raise ValueError('quota service returned a missing or invalid count')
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
        for _ in range(20):
            body = self.quotas.list_product_quotas(request).to_map()['body']
            for row in body.get('Quotas', []):
                if row.get('QuotaName') == name and not row.get('Dimensions'):
                    return dict(name=name, action=row['QuotaActionCode'], limit=_count(row['TotalQuota']),
                                used=_count(row.get('TotalUsage')), adjustable=row.get('Adjustable'))
            request.next_token = body.get('NextToken')
            if not request.next_token:
                break
        raise ValueError(f'quota {name} unavailable')

    def eip_detail(self, listed):
        # After an approved increase the list and individual record can
        # temporarily disagree. Check the same account-wide quota by ID.
        request = self.models.GetProductQuotaRequest(product_code='eip', quota_action_code=listed['action'])
        row = self.quotas.get_product_quota(request).to_map()['body']['Quota']
        if (row.get('ProductCode') != 'eip' or row.get('QuotaActionCode') != listed['action']
                or row.get('QuotaName') != listed['name'] or row.get('Dimensions')):
            raise ValueError('unexpected EIP quota identity')
        return dict(limit=_count(row['TotalQuota']), used=_count(row['TotalUsage']))

    def regional(self, region):
        from alibabacloud_vpc20160428.client import Client
        from alibabacloud_vpc20160428 import models as vpc
        client = Client(self.connection(region, f'vpc.{region}.aliyuncs.com'))
        eips = client.describe_eip_addresses(vpc.DescribeEipAddressesRequest(
            region_id=region, page_size=10)).to_map()['body']
        packages = client.describe_common_bandwidth_packages(vpc.DescribeCommonBandwidthPackagesRequest(
            region_id=region, page_size=10)).to_map()['body']
        # Count all existing packages against the published limit conservatively.
        return dict(eips_present=_count(eips['TotalCount']), packages_present=_count(packages['TotalCount']))


def check(reader, demand):
    """demand maps each region to additional (EIPs, packages, largest group)."""
    if not demand or any(not re.fullmatch('[a-z][a-z0-9-]{1,31}', r) for r in demand):
        raise ValueError('invalid region selection')
    for addresses, groups, size in demand.values():
        if any(type(i) is not int or i < 0 for i in (addresses, groups, size)) or size not in (1, 2):
            raise ValueError('invalid regional demand')
    eip = reader.quota('eip', 'eip_quota_instances_num')
    detail = reader.eip_detail(eip)
    cbwp = reader.quota('cbwp', 'cbwp_quota_eip_num')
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
    except Exception as exc:
        code = str(getattr(exc, 'code', 'unavailable'))
        if not re.fullmatch('[a-zA-Z0-9_.-]{1,80}', code):
            code = 'unavailable'
        raise RuntimeError(f'cannot confirm Aliyun bandwidth quotas ({type(exc).__name__}, {code})') from None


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
