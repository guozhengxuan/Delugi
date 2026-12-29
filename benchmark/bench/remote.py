"""Reusable publication and campaign orchestration behind the Fabric tasks."""
from __future__ import annotations
from contextlib import contextmanager
import copy
import math
import re
from pathlib import Path
from .config import Settings, committee_key, read, ROOT
from .instance import InstanceManager
from . import fleet_python
import alibaba_deployment as cloud
import campaign_execute as execution
import compact_campaign as contract
import deployment_prepare as prep
import remote_native
import wan_bandwidth


class Backend:
    def __init__(self, settings, authorization, root, manager_factory=InstanceManager):
        self.settings=settings;self.authorization=authorization;self.root=Path(root)
        self.catalog=read(authorization['catalog']);self.managers={};self.publishers={};self.inventories={}
        self.failed=False;self.manager_factory=manager_factory

    def _run_binding(self, nodes):
        if (self.authorization.get('kind') == 'delugi-fabric-run-v1'
                and self.settings.data['testbeds'][str(nodes)]['lease_plans']):
            return self.root/'fleet-identities'/f'{nodes}.json'
        return None

    def acquire(self,nodes):
        try:
            manager=self.manager_factory(self.settings,nodes)
            binding=self._run_binding(nodes)
            inventory=manager.create(run_binding=binding) if binding else manager.create()
            self.managers[nodes]=manager
            self.inventories[nodes]=inventory
            return inventory
        except BaseException:
            self.failed=True;raise

    def _require_live(self, nodes):
        # Only a supervised manager has a live meter. Never block release.
        guard = getattr(self.managers.get(nodes), 'require_live', None)
        if guard:
            guard()

    def publish_all(self, nodes, protocols):
        testbed = self.settings.data['testbeds'][str(nodes)]
        if (self.settings.data.get('provider', 'aliyun') != 'aliyun'
                or not testbed.get('lease_plans') or not testbed.get('overlay')):
            return {p: self.publish(nodes, p) for p in protocols}
        import regional_publication
        from concurrent.futures import ThreadPoolExecutor
        try:
            manager = self.managers[nodes]
            nonce = manager.record['overlay_nonce']
            inventory = self.inventories[nodes]
            self._require_live(nodes)
            # Capture mode omits the active bandwidth probe. Keep its separate
            # interpreter integrity gate, overlapping it with publication.
            with ThreadPoolExecutor(max_workers=1) as pool:
                runtime = None
                if self.authorization.get('offline_verifiers') and fleet_python.requires_alignment(
                        nodes, (read(path) for path in testbed['lease_plans'])):
                    runtime = pool.submit(fleet_python.verify, inventory['hosts'], manager.root, nonce,
                                          nodes=nodes, recheck=True)
                def guard():
                    self._require_live(nodes)
                    if runtime is not None and runtime.done():
                        runtime.result()
                records = regional_publication.publish_all(
                    inventory, testbed['overlay'], nonce, protocols,
                    lambda p, transfer: self.publish(nodes, p, transfer=transfer), guard)
                if runtime is not None:
                    runtime.result()
                return records
        except BaseException:
            self.failed = True
            raise

    def publish(self,nodes,protocol,*,transfer=None):
        self._require_live(nodes)
        key='common' if protocol in ('delugi','raptr') else protocol
        try:
            if (nodes,key) not in self.publishers:
                identity=contract.digest(self.authorization['artifact_bindings'][key])[:24]
                directory=self.managers[nodes].root/'publications'/identity
                directory.mkdir(parents=True,exist_ok=True,mode=0o700)
                publisher=execution.Backend({'catalog':self.authorization['catalog']},directory)
                publisher.inventories[nodes]=self.inventories[nodes]
                self.publishers[nodes,key]=publisher
            return self.publishers[nodes,key].publish(nodes,protocol,transfer=transfer)
        except BaseException:
            self.failed=True;raise

    def remaining(self,nodes):return self.managers[nodes].remaining()

    def qualify_bandwidth(self, nodes, target):
        """One bounded preflight on the actual inventory before any trials."""
        self._require_live(nodes)
        testbed = self.settings.data['testbeds'][str(nodes)]
        opts = testbed.get('bandwidth_test')
        if opts is None:
            return None
        try:
            if self.remaining(nodes) < (self.settings.data['timeouts']['minimum_remaining_s']
                                        + wan_bandwidth.timeout_s(opts)):
                raise TimeoutError('insufficient lease time for WAN preflight and cleanup')
            hosts = self.inventories[nodes]['hosts']
            if len(hosts) != nodes:
                raise ValueError('incomplete WAN qualification fleet')
            if fleet_python.requires_alignment(nodes, (read(p) for p in testbed.get('lease_plans', ()))):
                manager = self.managers[nodes]
                fleet_python.verify(hosts, manager.root, manager.record['overlay_nonce'],
                                    nodes=nodes, recheck=True)
            report = wan_bandwidth.qualify(hosts, target, options=opts,
                private_intra_region=bool(testbed.get('lease_plans') and testbed.get('overlay')))
            report.update(plan_sha256=self.authorization['plan_sha256'],
                          inventory_sha256=contract.digest(self.inventories[nodes]), nodes=nodes)
            if report['passed'] is not True:
                self.failed = True
            return report
        except BaseException:
            self.failed = True
            raise

    def run(self,resolved,output):
        n=resolved['nodes'];p=resolved['protocol'];published=self.publish(n,p)
        mode=self.settings.data['testbeds'][str(n)]['network_mode']
        try:
            self._require_live(n)
            result=execution.run_published(resolved,published,output,self.catalog,mode,
                log_sample_hosts=self.authorization.get('log_sample_hosts'), persist_result=False,
                **({'defer_verification': True} if self.authorization.get('offline_verifiers') else {}))
            if result.get('status')=='failed':self.failed=True
            return result
        except BaseException:
            self.failed=True;raise

    def release(self,nodes):
        # execute() calls release even when acquire refused a previous fleet.
        # A failed new setup is already handled by InstanceManager.create.
        if self.failed and nodes not in self.managers:
            return {'status':'unbound'}
        manager=self.managers.get(nodes) or self.manager_factory(self.settings,nodes)
        # An ambiguous prior active trial reaches here without acquire. It must
        # clean the exact previous fleet, never provision a replacement first.
        if nodes in self.managers and self.settings.data['keep_alive'] and not self.failed:
            remaining=manager.remaining()
            finite=math.isfinite(remaining)
            if any(cloud.shared(read(p)) for p in self.settings.data['testbeds'][str(nodes)]['lease_plans']):
                return {'status':'retained','expires_in_s':remaining if finite else None,
                        'provider_auto_release':False, 'ecs_auto_release':finite,
                        'cleanup':'Explicit destroy required for EIPs and bandwidth packages'}
            return {'status':'retained','expires_in_s':remaining if finite else None,'provider_auto_release':finite}
        binding=self._run_binding(nodes)
        if binding is not None:
            if not binding.exists():
                if nodes in self.managers:
                    raise ValueError('lost fleet binding, reconcile before cleanup')
                # Interrupted before this attempt acquired the current fleet.
                return {'status':'unbound'}
            bound = Path(read(binding)['directory'])
            if nodes in self.managers and manager.root != bound:
                raise ValueError('fleet binding differs from the acquired testbed')
            return manager.action('destroy',expected_root=bound)
        if self.authorization.get('kind') == 'delugi-fabric-run-v1':
            # External inventories have no paid leases to recover. Never act
            # on an unrelated current pointer after a controller restart.
            if nodes not in self.managers:
                return {'status':'unbound'}
            return manager.action('destroy',expected_root=manager.root)
        return manager.action('destroy')


@contextmanager
def _rollback_new_testbeds(managers):
    """Undo a partial create/install without releasing reused fleets."""
    try:
        yield
    except BaseException as error:
        pending = []
        for nodes, manager in reversed(managers.items()):
            created = getattr(manager, 'created_root', None)
            if created is None:
                continue
            try:
                manager.action('destroy', expected_root=created)
            except Exception as failure:
                pending.append(f'{nodes} ({type(failure).__name__})')
        if pending:
            raise RuntimeError('cleanup pending for testbeds ' + ', '.join(pending)) from error
        raise


class Bench:
    refinement_meter = None
    trial_admission = None
    post_release = False
    offline_verifiers = None

    def __init__(self,settings='settings.json',params='parameters.json',*,manager_factory=InstanceManager,backend_factory=Backend):
        self.settings=Settings(settings)
        self.params=copy.deepcopy(params) if isinstance(params,dict) else read(params)
        self.plan,self.resolved=self.settings.plan(self.params)
        self.manager_factory=manager_factory;self.backend_factory=backend_factory

    def describe(self):
        return {'plan':self.plan,'resolved':self.resolved,'no_cloud_calls':True,'no_ssh':True}

    def validate(self):
        # Every selected adapter and binary is checked before provisioning.
        for n in self.plan['config']['committees']:
            t = self.settings.data['testbeds'][str(n)]
            if t['lease_plans']:
                probe_s = wan_bandwidth.timeout_s(t['bandwidth_test']) if not self.post_release and 'bandwidth_test' in t else 0
                execution.check_lease_window(self.plan,n,[cloud.validate_plan(read(p)) for p in t['lease_plans']],
                    self.settings.data['timeouts']['minimum_remaining_s'],observed_wan=t['network_mode']=='observed-wan-v1',
                    bandwidth_probe_s=probe_s)
        catalog=read(self.settings.data['artifacts'])
        selected=execution.catalog_keys(self.plan['config']['protocols'])
        if not selected<=set(catalog):raise ValueError('saved artifact catalog lacks selected implementations')
        # Allow a reusable superset catalog while retaining exact selected roles.
        for resolved in self.resolved:
            if resolved['protocol'] in (*execution.NATIVE, 'autobahn-blips'):
                execution.native_settings(resolved)
        bindings=execution.validate_artifacts(self.plan['config'],{p:catalog[p] for p in selected})
        if self.post_release:
            import offline_campaign
            if self.settings.provider == 'gcp' or any(
                    self.settings.data['testbeds'][str(n)]['network_mode'] != 'observed-wan-v1'
                    for n in self.plan['config']['committees']):
                raise ValueError('post-release capture requires the observed Aliyun WAN')
            checked = offline_campaign.verifiers(self.plan, catalog)
            if self.offline_verifiers is not None and self.offline_verifiers != checked:
                raise ValueError('offline verifier changed after planning')
            self.offline_verifiers = checked
        return bindings

    def lifecycle(self,action):
        self._require_supervisor()
        self.settings.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        with cloud.lease_lock(self.settings.root/'dispatch'):
            return self._lifecycle(action)

    def _lifecycle(self,action):
        result={}
        acquired={}
        with _rollback_new_testbeds(acquired):
            for n in self.plan['config']['committees']:
                manager=self.manager_factory(self.settings,n)
                if action=='create':
                    result[str(n)]=manager.create()
                    acquired[n]=manager
                else:
                    result[str(n)]=manager.action(action)
        return result

    def install(self):
        self._require_supervisor()
        self.validate()
        self.settings.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        with cloud.lease_lock(self.settings.root/'dispatch'):
            return self._install()

    def _install(self):
        bindings=self.validate()
        authorization={'catalog':self.settings.data['artifacts'],'artifact_bindings':bindings}
        backend=self.backend_factory(self.settings,authorization,self.settings.root/'installation',
                                     manager_factory=self.manager_factory)
        records={}
        with _rollback_new_testbeds(backend.managers):
            for n in self.plan['config']['committees']:
                backend.acquire(n)
                protocols = self.plan['config']['protocols']
                records[str(n)] = (backend.publish_all(n, protocols) if hasattr(backend, 'publish_all') else
                                   {p:backend.publish(n,p) for p in protocols})
        return {'status':'installed','committees':list(records),'reuses_publications':True}

    def _require_supervisor(self):
        if self.settings.provider == 'gcp':
            raise ValueError('GCP requires a separate deployment authorization and supervision')

    def remote(self,name=None,*,log_sample_hosts=None):
        self._require_supervisor()
        if log_sample_hosts is not None:
            if isinstance(log_sample_hosts, str) and re.fullmatch(r'0|[1-9][0-9]?', log_sample_hosts):
                log_sample_hosts = int(log_sample_hosts)
            if type(log_sample_hosts) is not int or not 0 <= log_sample_hosts <= min(self.plan['config']['committees']):
                raise ValueError('--log-sample-hosts must be between zero and the smallest committee size')
        self.validate()
        self.settings.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        with cloud.lease_lock(self.settings.root/'dispatch'):
            return self._remote(name, log_sample_hosts)

    def _remote(self,name=None,log_sample_hosts=None,*,deployment=None):
        if name is not None and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}',name):
            raise ValueError('run name must be a short filename component')
        bindings=self.validate()
        output=self.settings.root/'runs'/(name or self.plan['plan_sha256'][:24])
        auth={'schema':1,'kind':'delugi-fabric-run-v1','plan_sha256':self.plan['plan_sha256'],
            'catalog':self.settings.data['artifacts'],'artifact_bindings':bindings,
            'settings':copy.deepcopy(self.settings.data),
            'controller_sources':{str(p.relative_to(ROOT)):prep.sha(p) for folder in ('benchmark','scripts')
                                  for p in sorted((ROOT/folder).rglob('*.py'))}}
        if self.post_release:
            auth['offline_verifiers'] = self.offline_verifiers
        if log_sample_hosts is not None:
            auth['log_sample_hosts'] = log_sample_hosts
        if deployment is not None:
            auth.update(kind='delugi-gcp-run-v1', deployment_sha256=deployment)
        auth['lease_hashes'] = {p:prep.sha(p) for t in self.settings.data['testbeds'].values()
                                for p in t['lease_plans']}
        def validate(plan,authorization):
            if plan!=self.plan or authorization!=auth:raise ValueError('run identity changed')
            if self.validate()!=bindings:raise ValueError('artifact changed after planning')
            return bindings
        def backend(authorization,root):
            return self.backend_factory(self.settings,authorization,root,manager_factory=self.manager_factory)
        state=execution.execute(self.plan,auth,output,validate=validate,backend_factory=backend,
            minimum_remaining_s=self.settings.data['timeouts']['minimum_remaining_s'],
            refinement_meter=self.refinement_meter, trial_admission=self.trial_admission)
        return self.outcome(state, output)

    @staticmethod
    def outcome(state, output):
        skipped = sum(row['status'] == 'not_run' for row in state['rows'])
        return {'status':state['status'],'output':str(output),'runs':len(state['rows']) - skipped,'not_run':skipped,
                'failed_trials':[row['trial_id'] for row in state['rows'] if row['status'] == 'failed'],
                'results':str(output/'results.csv'),'error':state.get('error'),
                'reports':state.get('reports'),'plots':state.get('plots'),'refinements':state.get('refinements'),
                'refinement_admissions':state.get('refinement_admissions')}

    def logs(self,name=None):
        from .logs import LogParser
        return LogParser(self.run_directory(name)).export()

    def run_directory(self,name=None):
        if name is not None and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}',name):raise ValueError('invalid run name')
        return self.settings.root/'runs'/(name or self.plan['plan_sha256'][:24])


def manage(settings, action, nodes=None):
    """Cleanup never depends on a valid workload, specification or artifacts."""
    selected=Settings(settings)
    if selected.provider == 'gcp':
        raise ValueError('GCP management is on the separate provider branch')
    selected.root.mkdir(parents=True,exist_ok=True,mode=0o700)
    with cloud.lease_lock(selected.root/'dispatch'):
        available={committee_key(key) for key in selected.data['testbeds']}
        available.update(committee_key(p.parent.name)
                         for p in (selected.root/'testbeds').glob('*/current.json'))
        if nodes is None:
            nodes=sorted(available)
        elif (not isinstance(nodes, list) or not nodes
              or any(type(n) is not int or n not in available for n in nodes)
              or len(nodes) != len(set(nodes))):
            raise ValueError('select distinct configured or previously saved committee sizes')
        # Check the entire selector before performing even the first mutation.
        return {str(n):InstanceManager(selected,n).action(action) for n in nodes}
