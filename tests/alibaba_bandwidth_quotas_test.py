"""Fault injection for quota reads. No credentials, network or creation requests."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import alibaba_bandwidth_quotas as q


REGION = 'ap-southeast-1'
EIP = dict(ProductCode='eip', QuotaName='eip_quota_instances_num', QuotaActionCode='q_test',
           Dimensions={}, TotalQuota=60, TotalUsage=13)
PACKAGE = dict(ProductCode='cbwp', QuotaName='cbwp_quota_eip_num', QuotaActionCode='q_other',
               Dimensions={}, TotalQuota=100, TotalUsage=0)


def response(**body):
    return SimpleNamespace(to_map=lambda: {'body': body})


class QuotaReads(unittest.TestCase):
    def setUp(self):
        r = self.reader = object.__new__(q.Reader)
        r.models = SimpleNamespace(ListProductQuotasRequest=SimpleNamespace, GetProductQuotaRequest=dict)
        r.quotas = Mock()
        self.listed = r.quotas.list_product_quotas
        self.detail = r.quotas.get_product_quota
        self.detail.return_value = response(Quota=EIP)
        r.regional = Mock(return_value=dict(eips_present=0, packages_present=0))
        self.sleep = self.mock('time.sleep')
        self.mock('credentials', return_value=({}, [REGION]))
        self.mock('Reader', return_value=r)

    def mock(self, name, **kwargs):
        p = patch('alibaba_bandwidth_quotas.' + name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def inspect(self):
        return q.inspect('unused', {REGION: (6, 3, 2)})

    def test_absent_row_restarts_from_page_one_and_preserves_conservative_limit(self):
        self.listed.side_effect = [response(Quotas=[], NextToken='private-cursor'),
                                   response(Quotas=[dict(EIP, Dimensions={'region': 'other'})]),
                                   response(Quotas=[EIP]), response(Quotas=[PACKAGE])]
        self.detail.return_value = response(Quota=dict(EIP, TotalUsage=15))
        with self.assertLogs(q.LOG, 'WARNING') as logs:
            result = self.inspect()
        self.assertTrue(result['passed'])
        self.assertEqual(result['eip_available_conservative'], 45)
        self.assertEqual(self.sleep.call_args_list, [call(1)])
        self.assertFalse(hasattr(self.listed.call_args_list[2].args[0], 'next_token'))
        self.assertIn('account quota absent after 2 page(s)', logs.output[0])
        self.assertNotIn('private-cursor', logs.output[0])

    def test_missing_cbwp_fails_closed_after_three_reads(self):
        self.listed.side_effect = [response(Quotas=[EIP])] + [response(Quotas=[])] * 3
        with self.assertLogs(q.LOG, 'WARNING'), self.assertRaisesRegex(
                RuntimeError, REGION + '.*ListProductQuotas cbwp_quota_eip_num.*absent.*3/3'):
            self.inspect()
        self.assertEqual(self.sleep.call_args_list, [call(1), call(2)])
        self.assertEqual(self.listed.call_count, 4)
        self.detail.assert_called_once()
        self.reader.regional.assert_not_called()

    def test_missing_usage_has_its_own_diagnostic_and_never_means_zero(self):
        self.listed.return_value = response(Quotas=[EIP])
        self.detail.return_value = response(Quota=dict(EIP, TotalUsage=None))
        with self.assertLogs(q.LOG, 'WARNING'), self.assertRaisesRegex(
                RuntimeError, 'GetProductQuota.*missing TotalUsage.*3/3'):
            self.inspect()
        self.assertEqual(self.detail.call_count, 3)
        self.listed.assert_called_once()

    def test_repeated_cursor_has_finite_cost(self):
        self.listed.return_value = response(Quotas=[], NextToken='private-cursor')
        with self.assertLogs(q.LOG, 'WARNING') as logs, self.assertRaisesRegex(
                RuntimeError, 'invalid pagination cursor on page 2.*3/3') as error:
            self.inspect()
        self.assertEqual(self.listed.call_count, 6)
        self.assertNotIn('private-cursor', str(error.exception) + str(logs.output))

    def test_wrong_identity_and_invalid_count_are_terminal(self):
        self.listed.return_value = response(Quotas=[EIP])
        for change, reason in ((dict(QuotaName='other'), 'identity'),
                               (dict(TotalQuota=-1), 'invalid TotalQuota'),
                               (dict(TotalUsage='0'), 'invalid TotalUsage')):
            self.detail.return_value = response(Quota=dict(EIP, **change))
            with self.assertRaisesRegex(RuntimeError, reason + '.*1/3'):
                self.inspect()
        self.assertEqual(self.detail.call_count, 3)
        self.sleep.assert_not_called()

    def test_explicit_shortage_is_never_retried(self):
        self.listed.side_effect = [response(Quotas=[EIP]), response(Quotas=[PACKAGE])]
        self.detail.return_value = response(Quota=dict(EIP, TotalUsage=55))
        result = self.inspect()
        self.assertFalse(result['passed'])
        self.assertIn('short by 1', result['blockers'][-1])
        self.sleep.assert_not_called()

    def test_transient_and_permission_failures_do_not_disclose_sdk_text(self):
        def error(status):
            e = Exception('sensitive signed URL')
            e.status_code = status
            e.code = 'sensitive-token'
            return e
        self.listed.side_effect = [error(503), TimeoutError('sensitive URL'), error(403)]
        with self.assertLogs(q.LOG, 'WARNING') as logs, self.assertRaisesRegex(
                RuntimeError, 'HTTP 403.*3/3') as err:
            self.inspect()
        self.assertNotIn('sensitive', str(err.exception) + str(logs.output))
        self.assertEqual(self.sleep.call_args_list, [call(1), call(2)])
        self.listed.side_effect = [error(403)]
        with self.assertRaisesRegex(RuntimeError, 'HTTP 403.*1/3'):
            self.inspect()
        self.assertEqual(self.sleep.call_count, 2)

    def test_sdk_transport_error_then_recovery(self):
        transport = type('RetryError', (Exception,), {'__module__': 'darabonba.exceptions'})
        exc = Exception('sensitive wrapper')
        exc.inner_exception = transport('sensitive url')
        self.listed.side_effect = [exc, response(Quotas=[EIP]), response(Quotas=[PACKAGE])]
        with self.assertLogs(q.LOG, 'WARNING') as logs:
            self.assertTrue(self.inspect()['passed'])
        self.sleep.assert_called_once_with(1)
        self.assertIn('SDK transport error', logs.output[0])
        self.assertNotIn('sensitive', str(logs.output))

    def test_regional_read_retries_only_failed_endpoint(self):
        import sys
        client = Mock()
        client.describe_eip_addresses.return_value = response(TotalCount=0)
        client.describe_common_bandwidth_packages.side_effect = [response(), response(TotalCount=2)]
        fake = SimpleNamespace(DescribeEipAddressesRequest=dict, DescribeCommonBandwidthPackagesRequest=dict)
        modules = {'alibabacloud_vpc20160428': SimpleNamespace(models=fake),
                   'alibabacloud_vpc20160428.client': SimpleNamespace(Client=lambda _: client)}
        self.reader.connection = Mock()
        del self.reader.regional
        self.listed.side_effect = [response(Quotas=[EIP]), response(Quotas=[PACKAGE])]
        with patch.dict(sys.modules, modules), self.assertLogs(q.LOG, 'WARNING') as logs:
            result = self.inspect()
        self.assertIn('DescribeCommonBandwidthPackages ' + REGION, logs.output[0])
        self.assertEqual(result['regions'][REGION]['packages_present'], 2)
        client.describe_eip_addresses.assert_called_once()
        self.assertEqual(client.describe_common_bandwidth_packages.call_count, 2)
