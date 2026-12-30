"""Loom/Narwhal-style deployment settings and separate bench/node parameters."""
from __future__ import annotations
import copy
import json
import os
import re
from pathlib import Path
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'scripts'))
import compact_campaign as campaign
import campaign_adapters as adapters
import wan_bandwidth
from evaluation_parameters import WAN_TRANSPORT


def read(path):
    return json.loads(Path(path).expanduser().read_text())


def path_at(base, value):
    p = Path(value).expanduser()
    return str((p if p.is_absolute() else base/p).resolve())


def committee_key(key):
    """Parse a canonical settings or on-disk testbed key, including for cleanup."""
    if not isinstance(key, str) or not re.fullmatch(r'[1-9][0-9]?', key):
        raise ValueError('invalid committee size')
    return campaign.integer(int(key), campaign.COMMITTEE_RANGE.start,
                            campaign.COMMITTEE_RANGE.stop - 1, 'committee size')


def _items(value, flag):
    items = [s.strip() for s in str(value).split(',')]
    if not all(items) or len(set(items)) != len(items):
        raise ValueError(f'--{flag} requires distinct, nonempty comma-separated values')
    return items


def selected_nodes(nodes):
    """A missing selector and an invalid selector must never mean the same thing."""
    if nodes is None:
        return None
    return [committee_key(key) for key in _items(nodes, 'nodes')]


def _number(value, flag):
    if not re.fullmatch(r'0|[1-9][0-9]*', str(value)):
        raise ValueError(f'--{flag} requires an unsigned decimal integer')
    return int(value)


def select_parameters(path, protocols=None, nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Load a fresh parameter file for this invocation. Apply before plan hashing."""
    value = copy.deepcopy(path) if isinstance(path, dict) else read(path)
    bench = value['bench']
    if protocols is not None:
        bench['protocols'] = _items(protocols, 'protocols')
    if nodes is not None:
        bench['nodes'] = selected_nodes(nodes)
    if rate is not None:
        bench['rate'] = [_number(s, 'rate') for s in _items(rate, 'rate')]
        # A single explicit point has no interval to refine.
        if len(bench['rate']) == 1 and refine_points is None:
            bench.pop('refinement', None)
    if tx_size is not None:
        bench['tx_size'] = _number(tx_size, 'tx-size')
    if refine_points is not None:
        points = _number(refine_points, 'refine-points')
        if points:
            bench.setdefault('refinement', {})['max_points'] = points
        else:
            bench.pop('refinement', None)
    if refine_scope is not None:
        if refine_scope not in ('shared', 'protocol'):
            raise ValueError('--refine-scope must be shared or protocol')
        if not bench.get('refinement', {}).get('max_points'):
            raise ValueError('--refine-scope needs a positive --refine-points or saved refinement limit')
        bench['refinement']['scope'] = refine_scope
    return value


def parameters(value):
    campaign.fields(value, ('bench', 'node', 'specification'), 'benchmark parameters')
    b, n = value['bench'], value['node']
    campaign.fields(b, ('protocols','nodes','rate','tx_size','duration','drain','runs','faults','cases','fault_rate','seed',
                        *(key for key in ('refinement', 'schedule', 'warmup', 'controller_version', 'silent_window') if isinstance(b, dict) and key in b)), 'bench')
    campaign.fields(n, ('Delta_ms','delay_ms','egress_mbps','batching','proposal_budget','transport','protocol_options',
                        *(key for key in ('tcp_window','host_vcpus') if isinstance(n,dict) and key in n)), 'node')
    options=n['protocol_options']
    if not isinstance(options,dict) or set(options)-set(campaign.ALL_PROTOCOLS) or any(not isinstance(v,dict) for v in options.values()):
        raise ValueError('protocol_options must name supported implementations with object values')
    if not isinstance(b['protocols'],list) or any(not isinstance(p,str) for p in b['protocols']):
        raise ValueError('protocols must be a list of implementation names')
    cases = b['cases']
    if not isinstance(cases,list) or not cases or cases[0]!='healthy' or len(cases)!=len(set(cases)):
        raise ValueError('cases must start with healthy and be distinct')
    # These hooks implement one fixed faulty identity. f>1 is not silently
    # approximated by stopping one node; add the appropriate hook first.
    if type(b['faults']) is not int or b['faults'] != (1 if len(cases)>1 else 0):
        raise ValueError('supported hooks require faults=0 for healthy only or faults=1 with unfavorable cases')
    config = {'schema':1,'kind':campaign.KIND,'protocols':b['protocols'],
        'committees':b['nodes'] if isinstance(b['nodes'],list) else [b['nodes']],
        'total_honest_input_tps':b['rate'] if isinstance(b['rate'],list) else [b['rate']],
        'useful_transaction_bytes':b['tx_size'],'duration':{'warmup_s':b.get('warmup', 0),'measure_s':b['duration'],'drain_s':b['drain']},
        'repeats':b['runs'],'supplemental_points_or_reruns_per_curve':0,'seed':b['seed'],
        'fault_cases':cases[1:],'fault_input_tps':b['fault_rate'],
        'network':{'added_one_way_delay_ms':n['delay_ms'],'validator_egress_mbps':n['egress_mbps']},
        'timing':{'Delta_ms':n['Delta_ms'],'mapping':'native_reviewed'},'shared_transport':n['transport'],
        'batching':n['batching'],'proposal_budget':n['proposal_budget'],
        'protocol_options':{p:copy.deepcopy(options.get(p,{})) for p in b['protocols']},'specification':value['specification']}
    for key in ('refinement', 'schedule', 'controller_version', 'silent_window'):
        if key in b:
            config[key] = b[key]
    for key in ('tcp_window','host_vcpus'):
        if key in n:
            config[key] = n[key]
    return campaign.validate(copy.deepcopy(config))


class Settings:
    def __init__(self, filename):
        self.filename = Path(filename).expanduser().resolve()
        self.data = read(self.filename)
        self.provider = self.data.get('provider', 'aliyun')
        if self.provider != 'aliyun':
            raise ValueError('unknown deployment provider')
        campaign.fields(self.data, ('schema','loom_settings','state_directory','artifacts','testbeds',
            'ssh','ports','resources','timeouts','keep_alive',
            *(['provider'] if 'provider' in self.data else [])), 'deployment settings')
        if type(self.data['schema']) is not int or self.data['schema']!=1 or type(self.data['keep_alive']) is not bool:
            raise ValueError('settings schema1 and explicit keep_alive boolean required')
        for key in ('loom_settings','state_directory','artifacts'):
            self.data[key]=path_at(self.filename.parent,self.data[key])
        self.root=Path(self.data['state_directory'])
        campaign.fields(self.data['ssh'],('user','python','interface','connect_timeout_s','keepalive_s','keepalive_count'),'ssh')
        if self.data['ssh']['user']!='root':raise ValueError('current dedicated-host adapters require root')
        for key in ('connect_timeout_s','keepalive_s','keepalive_count'):
            campaign.integer(self.data['ssh'][key],1,300,key)
        campaign.fields(self.data['ports'],('consensus','control'),'ports')
        for v in self.data['ports'].values():campaign.integer(v,1024,65535,'port')
        if len(set(self.data['ports'].values()))!=2:raise ValueError('distinct consensus/control ports required')
        campaign.fields(self.data['resources'],('cpus','memory_bytes'),'resources')
        cpus=self.data['resources']['cpus']
        if not isinstance(cpus,list) or not cpus or cpus!=sorted(set(cpus)) or any(type(v)is not int or v<0 for v in cpus):
            raise ValueError('ordered distinct CPU identities required')
        campaign.integer(self.data['resources']['memory_bytes'],1,2**50,'memory bytes')
        campaign.fields(self.data['timeouts'],('provision_s','poll_s','install_s','minimum_remaining_s'),'timeouts')
        for k,v in self.data['timeouts'].items():campaign.integer(v,1,7200,k)
        if not isinstance(self.data['testbeds'],dict):raise ValueError('testbeds must be a map keyed by committee size')
        for key,t in self.data['testbeds'].items():
            committee_key(key)
            extra = ('bandwidth_test',) if isinstance(t,dict) and 'bandwidth_test' in t else ()
            campaign.fields(t,('lease_plans','inventory','network_mode','overlay',*extra),'testbed')
            if t['network_mode'] not in ('controlled','observed-wan-v1'):raise ValueError('unknown network mode')
            if bool(t['lease_plans'])==bool(t['inventory']):raise ValueError('choose lease plans or an existing inventory')
            if not isinstance(t['lease_plans'],list):raise ValueError('lease_plans must be a list')
            t['lease_plans']=[path_at(self.filename.parent,p) for p in t['lease_plans']]
            if t['inventory']:t['inventory']=path_at(self.filename.parent,t['inventory'])
            if t['overlay'] is not None:
                import wan_overlay
                t['overlay']=wan_overlay.settings(t['overlay'],int(key))
            if extra:
                if t['network_mode'] != 'observed-wan-v1':
                    raise ValueError('the bandwidth probe requires an observed WAN')
                t['bandwidth_test'] = wan_bandwidth.settings(t['bandwidth_test'])
                if t['bandwidth_test'].get('diagnostic_only'):
                    raise ValueError('diagnostic-only bandwidth requires the supervised GCP backend')

    def plan(self, params):
        plan=campaign.create_plan(parameters(params))
        resolved=adapters.resolve_plan(plan)
        if plan['config'].get('host_vcpus') == 8:
            if (self.provider != 'aliyun' or self.data['resources'] != dict(cpus=list(range(8)), memory_bytes=32*2**30)):
                raise ValueError('8-vCPU profile requires a dedicated 8-vCPU / 32 GiB Aliyun testbed')
        for n in plan['config']['committees']:
            if str(n) not in self.data['testbeds']:raise ValueError(f'no saved testbed for {n} nodes')
            t=self.data['testbeds'][str(n)]
            if t['network_mode']=='observed-wan-v1' and plan['config']['network']['added_one_way_delay_ms']:
                raise ValueError('observed WAN cannot silently ignore a requested added delay')
            if plan['config'].get('host_vcpus') == 8 and not t['lease_plans']:
                raise ValueError('8-vCPU profile requires owned leases with a verified instance type')
            if t['lease_plans']:
                import alibaba_deployment as cloud
                leases=[cloud.validate_plan(read(p)) for p in t['lease_plans']]
                if plan['config'].get('host_vcpus') == 8 and any(
                        p['instance_type'] != 'ecs.g9i.2xlarge' for p in leases):
                    raise ValueError('8-vCPU profile requires matching ecs.g9i.2xlarge leases')
                if sum(p['maximum_instances'] for p in leases)!=n:raise ValueError('saved regional leases must cover the exact committee')
                if len({p['region'] for p in leases})>1 and t['overlay'] is None:
                    raise ValueError('cross-region leases require the saved overlay configuration')
                if shared_fleet(leases, t):
                    rate = leases[0]['internet_max_bandwidth_out']
                    if plan['config']['network']['validator_egress_mbps'] != rate:
                        raise ValueError(f'shared EIP meter and benchmark must both use {rate} Mbps')
                    if all(p.get('monitored_budget') for p in leases):
                        # Historical settings can carry a probe. Never send it on a monitored lease.
                        t.pop('bandwidth_test', None)
                    else:
                        t['bandwidth_test'] = wan_bandwidth.settings(t.get('bandwidth_test'))
            if 'bandwidth_test' in t and t['bandwidth_test']['port'] in self.data['ports'].values():
                raise ValueError('bandwidth test requires a separate port')
        return plan,resolved


def shared_fleet(leases, testbed):
    """Check the chain of trust and the common public path before any SDK calls."""
    import alibaba_deployment as cloud
    if not any(cloud.shared(p) for p in leases):
        return False
    if (not all(cloud.shared(p) for p in leases) or not testbed.get('overlay')
            or testbed['network_mode'] != 'observed-wan-v1'):
        raise ValueError('shared EIPs require an all-shared observed-WAN overlay')
    if len({p['internet_max_bandwidth_out'] for p in leases}) != 1:
        raise ValueError('every region must use the same shared EIP rate')
    if (len({p['region'] for p in leases}) != len(leases)
            or len({str(Path(p['settings']).expanduser().resolve()) for p in leases}) != 1
            or any(p['campaign_budget'] != leases[0]['campaign_budget'] for p in leases)):
        raise ValueError('one shared regional lease per region, one account and one aggregate ledger required')
    return True


def example_parameters(nodes=4):
    old=read(ROOT/'benchmark/configs/compact-campaign.native-services.json')
    options={p:({} if p in ('delugi','raptr') else {'startup_seconds':10}) for p in campaign.PROTOCOLS}
    options['delugi']=old['protocol_options']['delugi']
    options['autobahn']['fast_path_timeout_ms']=None
    # Only choose valid defaults when importing a new inventory. Explicit
    # protocol selections in a saved file or on the CLI must fail if invalid.
    protocols = [p for p in campaign.PROTOCOLS if nodes in campaign.committee_sizes(p)]
    params={'bench':{'protocols':protocols,'nodes':[nodes],'rate':[100],
        'tx_size':1,'duration':60,'drain':15,'runs':1,'faults':1,
        'cases':['healthy','silent-first-leader'],'fault_rate':100,'seed':1},
        'node':{'Delta_ms':1000,'delay_ms':0,'egress_mbps':20,
            'batching':{'useful_bytes_target':None,'max_wait_ms':None},
            'proposal_budget':{'useful_bytes':None,'max_payload_refs':None},
            'transport':dict(WAN_TRANSPORT),'protocol_options':options},
        'specification':old['specification']}
    if nodes == 50:
        from spec_provenance import N50_MANIFEST, N50_PROFILE
        params['specification']['manifest']=N50_MANIFEST
        options['delugi'].update(ordering_mode='recovery',resource_profile=N50_PROFILE)
        params['bench'].update(tx_size=256,duration=20,drain=15,runs=1,
                               faults=0,cases=['healthy'],fault_rate=None)
        # Provisional WAN bound. Retain the native multiples and calibrate
        # against the deployed workload before interpreting timing claims.
        params['node'].update(Delta_ms=2000,egress_mbps=100)
    return params


def initialize(directory, loom, lease_paths=(), inventory=None, state_directory=None):
    """Import Loom and existing reviewed leases once; never reads access secrets."""
    import alibaba_deployment as cloud
    directory=Path(directory).expanduser().resolve();directory.mkdir(parents=True,exist_ok=True)
    if any((directory/f).exists() for f in ('settings.json','parameters.json')):
        raise ValueError('settings/parameters already exist; edit them in place')
    loom=Path(loom).expanduser().resolve();original=read(loom)
    port=original['ports']['consensus']
    # Freeze credential *paths*, not credentials; do not mutate Loom's project.
    saved=copy.deepcopy(original)
    for key in ('path','accesskey'):saved['key'][key]=path_at(loom.parent,saved['key'][key])
    leases=[]
    for source in lease_paths:
        record=read(source)
        leases.append(cloud.validate_plan(record.get('plan',record)))
    if bool(leases)==bool(inventory):raise ValueError('import saved regional leases OR an existing authenticated inventory')
    n=sum(p['maximum_instances'] for p in leases) if leases else len(read(inventory)['hosts'])
    committee_key(str(n))
    shared=any(cloud.shared(p) for p in leases)
    monitored = any('monitored_budget' in p for p in leases)
    if monitored and any(p.get('monitored_budget') != leases[0].get('monitored_budget') for p in leases):
        raise ValueError('cannot mix monitored and ordinary regional leases')
    cross=shared or len({p['region'] for p in leases})>1
    params=example_parameters(n)
    if shared:
        if n == 50 or (monitored and n in cloud.POOLED_LAYOUTS):
            name = f'parameters.monitored-n{n}.example.json' if monitored else 'parameters.shared-1gbps.example.json'
            if n == 31 and leases[0].get('monitored_budget') == cloud.N31_EXTENDED_POLICY:
                name = 'parameters.monitored-n31-eight.example.json'
            params=read(ROOT/'benchmark'/name)
        params['node'].update(egress_mbps=leases[0]['internet_max_bandwidth_out'],delay_ms=0)
        params['node']['protocol_options']['delugi']['proposal_compression']='off'
    if state_directory is None:
        state_home=Path(os.environ.get('XDG_STATE_HOME',''))
        if not state_home.is_absolute():
            state_home=Path.home()/'.local'/'state'
        parent=state_home/'delugi'/'benchmark'
        parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        private=Path(tempfile.mkdtemp(prefix='deployment-',dir=parent)).resolve()
    else:
        private=Path(path_at(directory,state_directory))
        private.mkdir(parents=True,mode=0o700)
    cloud.save(private/'loom-settings.json',saved)
    plans=[]
    for i,p in enumerate(leases):
        p['settings']=str(private/'loom-settings.json')
        target=private/f'regional-plan-{i}.json';cloud.save(target,p);plans.append(str(target))
    data={'schema':1,'loom_settings':str(private/'loom-settings.json'),
        'state_directory':str(private),'artifacts':str(private/'artifacts.json'),
        'testbeds':{str(n):{'lease_plans':plans,'inventory':str(Path(inventory).expanduser().resolve()) if inventory else None,
            'network_mode':'observed-wan-v1' if cross else 'controlled',
            'overlay':{'nodes':n,'subnet':'10.231.0.0/24','port':51820,'mtu':1380,'keepalive_s':15} if cross else None}},
        'ssh':{'user':'root','python':'/usr/bin/python3','interface':'eth0','connect_timeout_s':60,'keepalive_s':10,'keepalive_count':3},
        'ports':{'consensus':port,'control':port+1},'resources':{'cpus':[0,1,2,3],'memory_bytes':16*2**30},
        'timeouts':{'provision_s':600,'poll_s':5,'install_s':900,'minimum_remaining_s':1800},'keep_alive':True}
    if shared:
        if monitored and n in cloud.POOLED_LAYOUTS and any(p['instance_type']=='ecs.g9i.2xlarge' for p in leases):
            if any(p['instance_type']!='ecs.g9i.2xlarge' for p in leases):
                raise ValueError('mixed CPU pilot machine types')
            data['resources'] = dict(cpus=list(range(8)), memory_bytes=32*2**30)
            if leases[0]['monitored_budget'].get('schema') == 2:
                params['node']['host_vcpus'] = 8
                params['bench']['controller_version'] = 2
            else:
                from plan_cpu_pilot import default_profile
                params = default_profile()
        testbed=data['testbeds'][str(n)]
        shared_fleet(leases,testbed)
        testbed['bandwidth_test']=wan_bandwidth.settings()
        # ECS expiry does not release EIPs or packages. Default to explicit
        # teardown immediately after the entire sweep.
        data['keep_alive']=False
        if monitored:
            # Inputs must exist before authorization. The single-use supervisor
            # exclusively creates its own separate state tree upon launch.
            data['state_directory'] = str(private/'monitored-run')
            del testbed['bandwidth_test']
            # New templates only. Never rewrite a selected workload or approval.
            params['bench'].pop('refinement', None)
            if n == 4:
                protocols = [p for p in params['bench']['protocols'] if p != 'simpleit-dispersed']
                params['bench'].update(protocols=protocols+['commit-moonshot'], drain=5, faults=0,
                                       cases=['healthy'], fault_rate=None)
                options = params['node']['protocol_options']
                options.pop('simpleit-dispersed', None)
                options['commit-moonshot'] = read(ROOT/'benchmark/parameters.monitored-n31.example.json')[
                    'node']['protocol_options']['commit-moonshot']
            if n in cloud.POOLED_LAYOUTS:
                data['timeouts']['minimum_remaining_s'] = leases[0]['monitored_budget'].get('minimum_remaining_s', 600)
    cloud.save(directory/'settings.json',data);cloud.save(directory/'parameters.json',params)
    return {'settings':str(directory/'settings.json'),'parameters':str(directory/'parameters.json'),
        'state_directory':data['state_directory'],'artifact_catalog':data['artifacts'],'no_cloud_calls':True,'credentials_copied':False}
