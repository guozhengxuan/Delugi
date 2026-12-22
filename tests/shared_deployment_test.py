"""Offline acceptance of the Aliyun shared-bandwidth controller. No provider or SSH calls."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'benchmark'), str(ROOT/'scripts'), str(ROOT/'tests')]
import alibaba_bandwidth_quotas as quotas
import alibaba_deployment as cloud
import campaign_budget
import campaign_execute
import campaign_execute_test as fixtures
import wan_bandwidth
import wan_bandwidth_test as wan_fixtures
from bench import config, instance, logs, remote


REGIONS = {'eu-central-1':13, 'eu-west-1':13, 'ap-southeast-1':12, 'ap-northeast-2':12}


class FakeQuotas:
    def __init__(self, limit=20, used=0, capacity=100, packages=0):
        self.limit=limit
        self.used=used
        self.capacity=capacity
        self.packages=packages

    def quota(self, product, name):
        return dict(name=name, used=self.used, limit=self.limit if product=='eip' else self.capacity)

    def eip_detail(self, listed):
        return dict(used=self.used, limit=self.limit)

    def regional(self, region):
        return dict(eips_present=0, packages_present=self.packages)


class SharedController(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root=Path(directory.name)
        self.ledger=campaign_budget.Ledger(self.root/'ledger')
        self.ledger.initialize(4_000_000,'a'*64)
        self.loom=self.root/'loom.json'
        cloud.save(self.loom,{'key':{'name':'test','path':'unused','accesskey':'must-not-be-read'},
                              'ports':{'consensus':8000},'instances':{'regions':list(REGIONS),'type':'ecs.g9i.xlarge'}})
        self.leases=[]
        for i,(region,n) in enumerate(REGIONS.items()):
            plan=dict(schema=1, profile='configured-evaluation-v1', settings=str(self.loom),region=region,
                 maximum_instances=n,system_disk_gib=200, instance_type='ecs.g9i.xlarge',
                 controller_cidr='192.0.2.9/32', key_pair='test', image_id='example',
                 vswitch_id='unused',vpc_id='unused', user_authorization='offline fixture',
                 internet_charge_type=quotas.METER, internet_max_bandwidth_out=1000,
                 shared_bandwidth=dict(eips_per_package=2,cny_per_gb=.8,traffic_budget_cny=5000),
                 lifetime_hours=1, budget_cny=75, hourly_quote_cny=2,cost_margin_cny=10,
                 campaign_budget=dict(path=str(self.ledger.path),authorization_sha256='a'*64))
            state=dict(plan=plan,run_id=f'run{i}')
            path=self.root/f'lease-{i}.json'
            cloud.save(path,state)
            self.leases.append(SimpleNamespace(path=path,state=state,plan=plan))
        self.manager=instance.InstanceManager(SimpleNamespace(data={'testbeds':{}},root=self.root),50)
        self.manager.root=self.root

    def test_account_quota_counts_and_published_floor(self):
        demand={r:(n,(n+1)//2,2) for r,n in REGIONS.items()}
        report=quotas.check(FakeQuotas(), demand)
        self.assertEqual(report['additional_eips'],50)
        self.assertEqual([r['additional_packages'] for r in report['regions'].values()],[7,7,6,6])
        self.assertIn('short by 30',report['blockers'][0])
        self.assertFalse(report['regions']['eu-west-1']['package_count_quota_verified'])
        self.assertTrue(quotas.check(FakeQuotas(55,5),demand)['passed'])
        for client in (FakeQuotas(50,1),FakeQuotas(60,capacity=1),FakeQuotas(60,packages=5)):
            self.assertFalse(quotas.check(client,demand)['passed'])
        for bad in [None,True,-1,1.5,'20']:
            with self.assertRaises(ValueError):quotas._count(bad)

    def test_disagreeing_eip_quota_endpoints_before_provisioning(self):
        demand={r:(n,(n+1)//2,2) for r,n in REGIONS.items()}
        client=FakeQuotas(60)
        for limit,used,free in ((20,0,20),(60,11,49),(60,0,60)):
            with patch.object(client,'eip_detail',return_value=dict(limit=limit,used=used)):
                result=quotas.check(client,demand)
            self.assertEqual(result['eip_available_conservative'],free)
            self.assertEqual(result['passed'],free>=50)
            self.assertEqual(result['eip']['limit'],60)
            self.assertEqual(result['eip_detail']['limit'],limit)
        with patch.object(client,'eip_detail',return_value=dict(limit=60,used=0)):
            client.limit=20
            self.assertFalse(quotas.check(client,demand)['passed'])

    def test_eip_detail_must_match_the_listed_account_quota(self):
        reader=object.__new__(quotas.Reader)
        reader.models=SimpleNamespace(GetProductQuotaRequest=dict)
        reader.quotas=Mock()
        listed=dict(name='eip_quota_instances_num',action='q_test')
        valid=dict(QuotaName=listed['name'],QuotaActionCode=listed['action'],
                   ProductCode='eip',TotalQuota=60,TotalUsage=0,Dimensions={})
        response=reader.quotas.get_product_quota.return_value.to_map
        response.return_value={'body':{'Quota':valid}}
        self.assertEqual(reader.eip_detail(listed),dict(limit=60,used=0))
        for change in (dict(QuotaActionCode='other'),dict(ProductCode='cbwp'),
                       dict(QuotaName='other'),dict(Dimensions={'regionId':'other'}),dict(TotalUsage=None)):
            response.return_value={'body':{'Quota':dict(valid,**change)}}
            with self.assertRaises(ValueError):reader.eip_detail(listed)

    def test_errors_are_redacted(self):
        with patch.object(quotas,'credentials',side_effect=RuntimeError('sensitive text')):
            with self.assertRaisesRegex(RuntimeError,'cannot confirm') as cm:
                quotas.inspect(self.loom,{})
        self.assertNotIn('sensitive',str(cm.exception))

    def test_tokyo_standard_bgp_price_and_full_lease_reserve(self):
        base=dict(self.leases[0].plan,region='ap-northeast-1',maximum_instances=10)
        options=dict(eips_per_package=2,cny_per_gb=.70,traffic_budget_cny=3150)
        plan=dict(base,shared_bandwidth=options)
        self.assertEqual(cloud.reservation_fen(cloud.validate_plan(plan)),(3150+75)*100)
        with self.assertRaisesRegex(ValueError,'regional CNY'):
            cloud.validate_plan(dict(base,shared_bandwidth=dict(options,cny_per_gb=.69)))
        with self.assertRaisesRegex(ValueError,'full-rate'):
            cloud.validate_plan(dict(base,shared_bandwidth=dict(options,traffic_budget_cny=3149.99)))
        with self.assertRaisesRegex(ValueError,'full-rate'):
            cloud.validate_plan(dict(plan,lifetime_hours=2))
        half = dict(plan, internet_max_bandwidth_out=500, shared_bandwidth=dict(options, traffic_budget_cny=1575))
        self.assertEqual(cloud.reservation_fen(cloud.validate_plan(half)), (1575+75)*100)
        with self.assertRaisesRegex(ValueError,'full-rate'):
            cloud.validate_plan(dict(half,shared_bandwidth=dict(options,traffic_budget_cny=1574.99)))

    def test_five_region_import_budget_and_quota_preflight(self):
        prices={'eu-central-1':(.50,2250),'eu-west-1':(.50,2250),'ap-southeast-1':(.75,3375),
                'ap-northeast-1':(.70,3150),'ap-northeast-2':(.80,3600)}
        private=self.root/'five-regions.json'
        original=config.read(self.loom)
        original['instances']['regions']=list(prices)
        cloud.save(private,original)
        paths=[]
        for region,(rate,reserve) in prices.items():
            plan=dict(self.leases[0].plan,settings=str(private),region=region,maximum_instances=10,
                      shared_bandwidth=dict(eips_per_package=2,cny_per_gb=rate,traffic_budget_cny=reserve))
            paths.append(self.root/f'{region}.json')
            cloud.save(paths[-1],plan)
        with patch.object(cloud,'Lease',side_effect=AssertionError('no SDK')):
            files=config.initialize(self.root/'import',private,paths,state_directory=self.root/'state')
        settings=config.Settings(files['settings'])
        params=config.read(files['parameters'])
        self.assertEqual(params['bench']['nodes'],[50])
        self.assertEqual(params['node']['egress_mbps'],1000)
        self.assertEqual(params['node']['protocol_options']['delugi']['proposal_compression'],'off')
        self.assertEqual(config.read(self.loom)['instances']['regions'],list(REGIONS))
        frozen=settings.data['loom_settings']
        self.assertEqual(config.read(frozen)['instances']['regions'],list(prices))
        testbed=settings.data['testbeds']['50']
        plans=[config.read(path) for path in testbed['lease_plans']]
        self.assertTrue(config.shared_fleet(plans,testbed))
        self.assertEqual([p['region'] for p in plans],list(prices))
        self.assertEqual({p['settings'] for p in plans},{frozen})
        self.assertEqual(sum(map(cloud.reservation_fen,plans)),(14625+5*75)*100)
        leases=[SimpleNamespace(plan=p,state={'run_id':p['region']}) for p in plans]
        with patch.object(quotas,'inspect',side_effect=lambda p,d:quotas.check(FakeQuotas(60,10),d)) as check:
            self.manager._shared_preflight(leases)
        demand={region:(10,5,2) for region in prices}
        check.assert_called_once_with(frozen,demand)
        self.assertFalse(quotas.check(FakeQuotas(60,11),demand)['passed'])
        self.assertFalse(quotas.check(FakeQuotas(60,packages=6),demand)['passed'])
        self.assertFalse(self.ledger.snapshot()['leases'])

    def test_entire_fleet_precedes_first_launch_and_skips_known_allocations(self):
        for lease in self.leases:lease.launch=Mock()
        self.manager.settings.data.update(timeouts={},ssh={})
        self.manager.selected={'network_mode':'observed-wan-v1','overlay':{'nodes':50}}
        self.manager.record={'leases':[str(l.path) for l in self.leases]}
        with patch.object(cloud,'Lease',side_effect=self.leases), patch.object(
                quotas,'inspect',side_effect=lambda p,d:quotas.check(FakeQuotas(),d)) as check:
            with self.assertRaisesRegex(ValueError,'short by 30'):self.manager._acquire()
            self.assertEqual(sum(row[1] for row in check.call_args.args[1].values()),26)
        for lease in self.leases:lease.launch.assert_not_called()
        self.assertFalse(self.ledger.snapshot()['leases'])
        self.leases[0].state['shared_network']={'groups':[{'id':'package','eips':[{'id':'a'},{'id':'b'}]}]}
        with patch.object(quotas,'inspect',side_effect=lambda p,d:quotas.check(FakeQuotas(50,2),d)) as check:
            self.manager._shared_preflight(self.leases)
            self.assertEqual(check.call_args.args[1]['eu-central-1'],(11,6,2))
        self.ledger.reserve('other',3_000_000,'b'*64)
        with patch.object(quotas,'inspect') as check:
            with self.assertRaisesRegex(ValueError,'aggregate budget'):self.manager._shared_preflight(self.leases)
            check.assert_not_called()

    def test_profile_and_reservation(self):
        plan=self.leases[0].plan
        self.assertEqual(cloud.reservation_fen(cloud.validate_plan(plan)),507500)
        for changes in [dict(eips_per_package=3),dict(traffic_budget_cny=4679),dict(cny_per_gb=.4),
                        dict(traffic_budget_cny=True),dict(cny_per_gb=float('nan'))]:
            bad=dict(plan,shared_bandwidth=dict(plan['shared_bandwidth'],**changes))
            with self.assertRaises(ValueError):cloud.validate_plan(bad)
        for changes in [dict(internet_max_bandwidth_out=100),dict(internet_charge_type='PayByBandwidth'),
                        dict(user_authorization=''),dict(budget_cny=501)]:
            with self.assertRaises(ValueError):cloud.validate_plan(dict(plan,**changes))
        fixed=dict(plan,internet_charge_type='PayByBandwidth')
        del fixed['shared_bandwidth']
        with self.assertRaises(ValueError):cloud.validate_plan(fixed)
        self.assertEqual(cloud.ecs_network(cloud.validate_plan(dict(fixed,internet_max_bandwidth_out=100)))['internet_max_bandwidth_out'],100)
        with self.assertRaisesRegex(ValueError,'regional CNY'):
            cloud.validate_plan(dict(plan,region='ap-northeast-2',shared_bandwidth=dict(plan['shared_bandwidth'],cny_per_gb=.70)))

    def test_launch_without_static_address_and_no_second_meter(self):
        saved=self.leases[0]
        lease=object.__new__(cloud.Lease)
        lease.path,lease.plan,lease.state=saved.path,saved.plan,saved.state
        lease.models=SimpleNamespace(**{key:dict for key in [
            'DescribePriceRequest','DescribePriceRequestSystemDisk','RunInstancesRequest','RunInstancesRequestSystemDisk',
            'CreateSecurityGroupRequest','CreateSecurityGroupRequestTag','ModifySecurityGroupPolicyRequest',
            'AuthorizeSecurityGroupRequest','AuthorizeSecurityGroupRequestPermissions','RunInstancesRequestTag']})
        requests={}
        def call(op,req):
            requests[op]=req
            if op=='describe_price':return {'PriceInfo':{'Price':{'Currency':'CNY','TradePrice':2}}}
            if op=='create_security_group':return {'SecurityGroupId':'sg-owned'}
            if op=='run_instances':return {'InstanceIdSets':{'InstanceIdSet':[f'i-{i}' for i in range(13)]}}
            return {}
        lease.call=call
        with patch.object(quotas,'inspect',return_value={'passed':False,'blockers':['insufficient EIPs']}):
            with self.assertRaisesRegex(ValueError,'insufficient EIPs'):lease.launch(13)
        self.assertFalse(requests)
        with patch.object(quotas,'inspect',return_value={'passed':True}):lease.launch(13)
        for op in ('describe_price','run_instances'):
            self.assertEqual(requests[op]['internet_max_bandwidth_out'],0)
            self.assertEqual(requests[op]['internet_charge_type'],'PayByBandwidth')
            self.assertNotIn('internet_max_bandwidth_in',requests[op])
        self.assertEqual(self.ledger.snapshot()['reserved_fen'],507500)

    def test_initialize_pins_public_path_and_original_codec(self):
        with patch.object(cloud,'Lease',side_effect=AssertionError('no SDK')):
            files=config.initialize(self.root/'import',self.loom,[l.path for l in self.leases],
                                    state_directory=self.root/'state')
        settings=config.Settings(files['settings'])
        params=config.read(files['parameters'])
        self.assertEqual(params['node']['egress_mbps'],1000)
        self.assertEqual(params['node']['protocol_options']['delugi']['proposal_compression'],'off')
        self.assertEqual(params['bench']['nodes'],[50])
        self.assertFalse(settings.data['keep_alive'])
        t=settings.data['testbeds']['50']
        self.assertEqual(t['network_mode'],'observed-wan-v1')
        self.assertEqual(t['bandwidth_test'],wan_bandwidth.settings())
        self.assertEqual(len(t['lease_plans']),4)
        self.assertEqual(t['overlay']['nodes'],50)
        self.assertTrue(config.shared_fleet([l.plan for l in self.leases],t))
        mixed = [l.plan for l in self.leases]
        mixed[0] = dict(mixed[0], internet_max_bandwidth_out=500)
        with self.assertRaisesRegex(ValueError, 'same shared EIP rate'):
            config.shared_fleet(mixed, t)
        for bad in (dict(t,overlay=None),dict(t,network_mode='controlled')):
            with self.assertRaises(ValueError):config.shared_fleet([l.plan for l in self.leases],bad)
        with self.assertRaises(ValueError):config.shared_fleet([self.leases[0].plan]*2,t)
        with patch.object(config.campaign,'create_plan',return_value={'config':{'committees':[50],
                'network':{'added_one_way_delay_ms':0,'validator_egress_mbps':100}}}),patch.object(
                config.adapters,'resolve_plan',return_value=[]),patch.object(config,'parameters',return_value={}):
            with self.assertRaisesRegex(ValueError,'1000 Mbps'):settings.plan(params)

    def test_independent_teardown_continues_after_one_error(self):
        manager=self.manager
        manager.base.mkdir(parents=True)
        cloud.save(manager.pointer,{'directory':str(self.root)})
        cloud.save(self.root/'testbed.json',{'leases':[str(l.path) for l in self.leases]})
        manager.settings.data['timeouts']={'provision_s':1,'poll_s':1}
        for lease in self.leases:lease.destroy=Mock(return_value={'closed':True})
        self.leases[0].destroy.side_effect=RuntimeError('unresolved')
        with patch.object(cloud,'Lease',side_effect=self.leases):
            with self.assertRaisesRegex(RuntimeError,'cleanup pending'):manager.action('destroy')
        for lease in self.leases:lease.destroy.assert_called_once()
        self.assertEqual(manager.record['cleanup_failures'],[dict(index=0,error_type='RuntimeError')])

    def test_interrupted_run_cannot_delete_a_replacement_fleet(self):
        files=config.initialize(self.root/'import',self.loom,[l.path for l in self.leases],
                                state_directory=self.root/'state')
        settings=config.Settings(files['settings'])
        catalog=self.root/'artifacts.json'
        cloud.save(catalog,{})
        auth={'kind':'delugi-fabric-run-v1','catalog':str(catalog)}
        backend=remote.Backend(settings,auth,self.root/'run')
        with patch.object(instance.InstanceManager,'_acquire',return_value={'hosts':[]}):
            backend.acquire(50)
        first=backend.managers[50]
        self.assertEqual(config.read(backend._run_binding(50))['directory'],str(first.root))
        other=first.base/'new'
        cloud.save(other/'testbed.json',dict(first.record,identity='different'))
        cloud.save(first.pointer,{'directory':str(other)})
        recovered=remote.Backend(settings,auth,self.root/'run')
        fresh=remote.Backend(settings,auth,self.root/'unrelated')
        with patch.object(cloud,'Lease',side_effect=AssertionError('must never access replacement lease')):
            with self.assertRaisesRegex(ValueError,'replaced'):
                recovered.release(50)
            with self.assertRaisesRegex(ValueError,'settings changed'):
                fresh.acquire(50)
            self.assertEqual(fresh.release(50),{'status':'unbound'})

    def test_retained_provider_obligations(self):
        cloud.save(self.leases[0].path,self.leases[0].plan)
        settings=SimpleNamespace(data={'keep_alive':True,'testbeds':{'50':{'lease_plans':[self.leases[0].path]}}})
        backend=object.__new__(remote.Backend)
        backend.settings=settings
        backend.managers={50:SimpleNamespace(remaining=lambda:3000)}
        backend.failed=False
        self.assertFalse(backend.release(50)['provider_auto_release'])


class Qualification(unittest.TestCase):
    def setUp(self):
        case=fixtures.Execution()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.case=case
        self.directory=case.root/'measured'
        self.opts=wan_bandwidth.settings()
        self.auth={'settings':{'testbeds':{'10':{'bandwidth_test':self.opts}}}}
        self.ok=True
        def qualify(backend,n,target):
            case.events.append('qualified')
            if self.ok:
                return dict(wan_bandwidth.qualify(wan_fixtures.hosts(n),target,options=self.opts,
                            connection_factory=wan_fixtures.FakeConnection),
                            plan_sha256=case.plan['plan_sha256'],inventory_sha256='a'*64)
            return dict(passed=self.ok,options=self.opts,plan_sha256=case.plan['plan_sha256'],
                        nodes=n,target_mbps=target,hosts=[{} for _ in range(n)],inventory_sha256='a'*64,
                        errors=[] if self.ok else ['under capacity'])
        case.factory.qualify_bandwidth=qualify

    def execute(self):
        return campaign_execute.execute(self.case.plan,self.auth,self.directory,
            backend_factory=self.case.factory,validate=lambda p,a:{'test':'offline'})

    def test_qualify_once_per_fleet_and_recheck_evidence(self):
        state=self.execute()
        self.assertEqual(state['status'],'completed')
        self.assertEqual(self.case.events.count('qualified'),1)
        self.assertLess(self.case.events.index('qualified'),next(i for i,e in enumerate(self.case.events)
                        if isinstance(e,tuple) and e[0]=='run'))
        self.assertTrue(config.read(self.directory/'summary.json')['bandwidth_checks'][0]['passed'])
        self.assertTrue(logs.LogParser(self.directory).bandwidth_checks[0]['passed'])
        self.execute()
        self.assertEqual(self.case.events.count('qualified'),1)
        (self.directory/'network'/'bandwidth-10-0.json').write_text('{}')
        with self.assertRaisesRegex(ValueError,'qualification'):self.execute()
        with self.assertRaisesRegex(logs.ParseError,'qualification'):logs.LogParser(self.directory)
        state['bandwidth_checks']=[]
        cloud.save(self.directory/'state.json',state)
        with self.assertRaisesRegex(ValueError,'missing passed'):self.execute()

    def test_failed_preflight_runs_no_trials(self):
        self.ok=False
        state=self.execute()
        self.assertEqual(state['status'],'failed')
        self.assertFalse(state['bandwidth_checks'][0]['passed'])
        self.assertEqual(self.case.events[-1],('release',10))
        self.assertFalse(any(isinstance(e,tuple) and e[0]=='run' for e in self.case.events))

    def test_crash_during_probe_never_replays_traffic(self):
        state=self.execute()
        state['fleets']['10']={'state':'qualifying'}
        cloud.save(self.directory/'state.json',state)
        self.case.events.clear()
        with self.assertRaisesRegex(RuntimeError,'without replaying'):self.execute()
        self.assertEqual(self.case.events,['backend',('release',10)])


if __name__ == '__main__':
    unittest.main()
