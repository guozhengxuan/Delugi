"""Persistent exact-ID testbeds. Loom supplies saved credentials/placement.

Lease templates are configured once. A new parameter file reuses the live fleet,
its authenticated host keys, and its publications until explicit destruction or
its provider-enforced expiry. This module never deletes a shared VPC or keypair.
"""
from __future__ import annotations
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
from queue import SimpleQueue
from threading import Event
import time
import uuid
from .config import read, ROOT, shared_fleet
from . import aliyun_packages, fleet_python
import alibaba_deployment as cloud
import alibaba_bandwidth_quotas
import deployment_prepare as prep
import compact_campaign as contract
import wan_overlay


def overlay_members(hosts, regional_rows, overlay):
    """Bind each overlay identity to the exact ECS endpoints in its lease."""
    by_id = {h['instance_id']: h for h in hosts}
    if (len(by_id) != len(hosts) or len(hosts) != overlay['nodes']
            or {h['replica'] for h in hosts} != set(range(overlay['nodes']))):
        raise ValueError('overlay requires one owned instance per replica')
    members, vpcs, private, public = {}, {}, set(), set()
    for plan, rows in regional_rows:
        region, vpc = plan['region'], plan['vpc_id']
        if not region or not vpc or vpcs.setdefault(region, vpc) != vpc:
            raise ValueError('one planned VPC per region required for private routing')
        if len(rows) != plan['maximum_instances']:
            raise ValueError('incomplete regional overlay membership')
        for row in rows:
            ident = row['InstanceId']
            host = by_id.pop(ident, None)
            if not host or host['region'] != region or row['Status'] != 'Running':
                raise ValueError('overlay placement differs from the running regional fleet')
            attrs = row.get('VpcAttributes') or {}
            ips = (attrs.get('PrivateIpAddress') or {}).get('IpAddress')
            if attrs.get('VpcId') != vpc or not isinstance(ips, list) or len(ips) != 1:
                raise ValueError('one private IPv4 in the planned VPC required')
            local = wan_overlay.endpoint(ips[0], private=True, subnet=overlay['subnet'])
            eip = wan_overlay.endpoint(host['ssh'].split('@')[1], private=False, subnet=overlay['subnet'])
            replica = host['replica']
            if ((row.get('PublicIpAddress') or {}).get('IpAddress') != [eip]
                    or host['advertised'].split(':')[0] != wan_overlay.address(replica, overlay)):
                raise ValueError('overlay or public endpoint differs from inventory')
            # Distinct VPCs in different regions may repeat private addresses.
            if (region, local) in private or eip in public:
                raise ValueError('duplicate regional private address or public endpoint')
            private.add((region, local))
            public.add(eip)
            members[replica] = dict(instance_id=ident, region=region, private_ipv4=local, public_ipv4=eip)
    if by_id:
        raise ValueError('missing regional overlay members')
    return members


def overlay_endpoint(region, peer):
    field = 'private_ipv4' if region == peer['region'] else 'public_ipv4'
    return field, peer[field]


class InstanceManager:
    def __init__(self, settings, nodes):
        if settings.data.get('provider') == 'gcp':
            raise ValueError('GCP requires a fresh supervised deployment')
        self.settings=settings;self.nodes=nodes
        self.selected=settings.data['testbeds'].get(str(nodes))
        self.base=settings.root/'testbeds'/str(nodes)
        self.pointer=self.base/'current.json'
        self.root=None;self.record=None
        # A loaded pointer can refer to a fleet owned by an earlier invocation.
        # Only this marker authorizes rolling back a newly created testbed.
        self.created_root=None

    def identity(self):
        # Probe duration and cutoffs bind the campaign, not the physical fleet.
        placement={k:v for k,v in self.selected.items() if k!='bandwidth_test'}
        if placement.get('overlay') and placement['lease_plans']:
            placement['routing'] = 'private-intra-region-v1'
        return contract.digest({'testbed':placement,
            'deployment':{k:v for k,v in self.settings.data.items() if k not in ('testbeds','artifacts','keep_alive')},
            'leases':[read(p) for p in self.selected['lease_plans']]})

    def load(self, *, expected_root=None):
        root = Path(read(self.pointer)['directory']) if self.pointer.exists() else None
        if expected_root is not None and root != expected_root:
            raise ValueError('saved testbed was replaced or lost, refusing to act on another lease')
        if root is None:return None
        self.root=root
        self.record=read(self.root/'testbed.json')
        # Managed testbed records belong to the selected committee directory.
        # A stale pointer copied from a different size must never retarget it.
        if self.record.get('schema') == 1 and (root.parent != self.base or root.resolve() != root):
            raise ValueError('saved testbed is outside the selected committee directory')
        return self.record

    def save(self):
        cloud.save(self.root/'testbed.json',self.record)

    def _check_lease_paths(self):
        directory = self.root.resolve()
        if any(Path(path).resolve().parent != directory for path in self.record['leases']):
            raise ValueError('lease outside the selected testbed, refusing lifecycle action')

    def create(self, *, run_binding=None):
        self.created_root = None
        try:
            return self._create(run_binding)
        except BaseException:
            # Explicit create and build tasks also use this entry point.
            # Release only our own failed new setup, after dropping its lock.
            if self.created_root is not None:
                self.action('destroy', expected_root=self.created_root)
            raise

    def _create(self, run_binding=None):
        if self.selected is None:raise ValueError('no configuration for this committee')
        self.base.mkdir(parents=True,exist_ok=True,mode=0o700)
        with cloud.lease_lock(self.base/'lifecycle'):
            previous=self.load()
            if run_binding is not None and run_binding.exists():
                if not previous or previous.get('closed') or read(run_binding)['directory'] != str(self.root):
                    raise ValueError('campaign already bound to a different or closed testbed')
            if previous and not previous.get('closed'):
                if previous['identity']!=self.identity():
                    raise ValueError('live deployment settings changed; destroy the saved testbed before reconfiguring it')
                self._check_lease_paths()
                if any('monitored_budget' in read(path) for path in self.selected['lease_plans']):
                    raise ValueError('monitored testbeds cannot be reacquired outside the owning supervisor')
            else:
                self.root=self.base/uuid.uuid4().hex;self.root.mkdir(mode=0o700)
                self.record={'schema':1,'identity':self.identity(),'leases':[], 'closed':False,'status':'preparing','overlay_nonce':uuid.uuid4().hex}
                # Save every ownership record before the first provider mutation.
                for i,path in enumerate(self.selected['lease_plans']):
                    p=dict(cloud.validate_plan(read(path)))
                    ports=self.settings.data['ports']
                    p['peer_port_ranges']=sorted(set(p.get('peer_port_ranges',['1500/1599','8000/8099','9000/9299']))|{str(v)+'/'+str(v) for v in ports.values()})
                    cloud.validate_plan(p);dest=self.root/f'lease-{i}.json'
                    cloud.save(dest,{'run_id':uuid.uuid4().hex[:16],'plan':p})
                    self.record['leases'].append(str(dest))
                self.save();cloud.save(self.pointer,{'directory':str(self.root)})
                self.created_root=self.root
            if self.record.get('status')=='ready' and self.record['leases']:
                if self.remaining()<self.settings.data['timeouts']['minimum_remaining_s']:
                    raise ValueError('saved fleet is near expiry; destroy it before creating a new lease')
                inventory=read(self.root/'inventory.json')
                expected={h['instance_id']:h['ssh'].split('@')[1] for h in inventory['hosts']}
                leases=[cloud.Lease(p) for p in self.record['leases']]
                regions=[(lease.plan, lease.refresh()) for lease in leases]
                live=[x for _,rows in regions for x in rows]
                actual={x['InstanceId']:x.get('PublicIpAddress',{}).get('IpAddress',[None])[0] for x in live}
                if actual!=expected or any(x['Status']!='Running' for x in live):
                    raise ValueError('saved fleet changed or stopped; inspect it before reuse')
                if self.selected['overlay']:
                    members=overlay_members(inventory['hosts'], regions, self.selected['overlay'])
                    if contract.digest(members) != self.record.get('overlay_members_sha256'):
                        raise ValueError('saved overlay placement changed; refusing testbed reuse')
                if run_binding is not None:
                    cloud.save(run_binding, {'directory':str(self.root)})
                return inventory
            if self.selected['inventory']:
                inventory=read(self.selected['inventory']);prep.validate_hosts(inventory)
                if len(inventory['hosts'])!=self.nodes:raise ValueError('inventory committee mismatch')
                old=self.record.get('inventory_sha256');current=contract.digest(inventory)
                if old and old!=current:raise ValueError('saved external inventory changed')
                self.record['inventory_sha256']=current
                cloud.save(self.root/'inventory.json',inventory)
                self.record['status']='ready';self.save();return inventory
            try:
                # Persist the exact campaign target under the lifecycle lock,
                # before any paid action. The current pointer can later move.
                if run_binding is not None:
                    cloud.save(run_binding, {'directory':str(self.root)})
                return self._acquire()
            except BaseException:
                # Keep exact lease identities even if creation had an unknown
                # outcome. destroy() recovers them through the original tokens.
                self.record['status']='setup_failed';self.save()
                raise

    def _acquire(self):
        leases=[cloud.Lease(p) for p in self.record['leases']]
        if shared_fleet([l.plan for l in leases], self.selected):
            self._shared_preflight(leases)
        regions,prepared=self._provision(leases)
        all_instances=[row for region, _ in regions for row in region]
        known_parts=[path.read_text() for _, path in regions]
        known=self.root/'known_hosts';known.write_text(''.join(known_parts));known.chmod(0o600)
        hosts=self._hosts(all_instances,known)
        if self.selected['overlay']:self._overlay(hosts,leases,prepared=prepared)
        else:
            for lease in leases:lease.peers()
        inventory={'schema':1,'hosts':hosts}
        prep.validate_hosts(inventory);cloud.save(self.root/'inventory.json',inventory)
        self.record.update(status='ready',expires_at=min(l.state['expires_at'] for l in leases));self.save()
        return inventory

    def _provision(self, leases):
        """Dispatch every region once. Only meter enrollment has a single writer."""
        offsets, count = [], 0
        for lease in leases:
            offsets.append(count)
            count += lease.plan['maximum_instances']
        if count != self.nodes or not leases:
            raise ValueError('wrong fleet size before regional dispatch')
        align = fleet_python.requires_alignment(self.nodes, (l.plan for l in leases))
        stopped, errors = Event(), SimpleQueue()
        monitor = cloud.budget_monitor.get()
        regions, prepared = [None] * len(leases), set()

        def provision(i, lease):
            # ContextVars do not automatically follow ThreadPoolExecutor work.
            # Revoke the authority to allocate on any sibling's failure.
            token = cloud.budget_monitor.set(
                lambda p: not stopped.is_set() and monitor is not None and monitor(p))
            try:
                return self._provision_region(i, lease, stopped)
            finally:
                cloud.budget_monitor.reset(token)

        def guarded(operation, *args, **kwargs):
            try:
                return operation(*args, **kwargs)
            except BaseException as error:
                # The coordinator may be waiting for a meter acknowledgement.
                # Revoke sibling allocations immediately, keeping the first cause.
                errors.put(error)
                stopped.set()
                raise

        with ThreadPoolExecutor(max_workers=len(leases)) as providers:
            packages = ThreadPoolExecutor(max_workers=self.nodes)
            try:
                pending = {providers.submit(guarded, provision, i, lease): ('region', i)
                           for i, lease in enumerate(leases)}
                while pending:
                    done, _ = wait(pending, return_when=FIRST_COMPLETED)
                    for task in done:
                        if stopped.is_set():
                            raise errors.get_nowait()
                        action, i = pending.pop(task)
                        result = task.result()
                        if action == 'package':
                            prepared.add(i)
                            continue
                        regional, known = regions[i] = result
                        hosts = self._authenticated_region(regional, known, offsets[i])
                        # Only the pooled supervisor returns hosts here, after
                        # charging their first NIC sample. Other fleets install
                        # behind the original full-inventory gate.
                        for h in hosts or ():
                            if stopped.is_set():
                                raise errors.get_nowait()
                            future = packages.submit(guarded, aliyun_packages.install, prep.Connection(h), h,
                                self.root, align=align, timeout=self.settings.data['timeouts']['install_s'],
                                cancelled=stopped)
                            pending[future] = ('package', h['replica'])
            finally:
                # Join every provider mutation before rollback. An ongoing SSH
                # install must not delay destruction or initiate any further work.
                stopped.set()
                packages.shutdown(wait=False, cancel_futures=True)
        return regions, prepared

    def _provision_region(self, i, lease, stopped):
        from alibaba_host_keys import inspect_keys
        timeout = self.settings.data['timeouts']
        def check():
            if stopped.is_set():
                raise RuntimeError('regional setup cancelled')
            cloud.require_monitor(lease.plan)
        check()
        if not lease.state.get('batches') or any('ids' not in b for b in lease.state['batches']):
            lease.launch(lease.plan['maximum_instances'])
        deadline = time.monotonic() + timeout['provision_s']
        while time.monotonic() < deadline:
            check()
            live = lease.refresh()
            if len(live) == lease.plan['maximum_instances'] and all(x['Status']=='Running' for x in live):
                break
            stopped.wait(timeout['poll_s'])
        else:
            raise TimeoutError('saved fleet did not become Running')
        if cloud.shared(lease.plan) and not lease.state.get('shared_network', {}).get('ready'):
            check()
            live = lease.attach_network()
            deadline = time.monotonic() + timeout['provision_s']
        auth = self.root / f'host-auth-{i}'
        while time.monotonic() < deadline:
            check()
            if inspect_keys(lease.path, auth)['status'] == 'verified':
                break
            stopped.wait(timeout['poll_s'])
        else:
            raise TimeoutError('provider-authenticated host keys not ready')
        return [(lease, x) for x in sorted(live, key=lambda x: x['InstanceId'])], auth/'known_hosts'

    def _authenticated_region(self, instances, known, offset):
        """A pooled supervisor returns regional hosts once their meter is active."""

    def _hosts(self, all_instances, known, offset=0):
        ssh=self.settings.data['ssh']
        hosts=[];overlay=self.selected['overlay'];ports=self.settings.data['ports'];resources=self.settings.data['resources']
        for replica,(lease,item) in enumerate(all_instances,offset):
            inv=prep.hosts_from_loom(self.settings.data['loom_settings'],lease.path,[item['InstanceId']],known,
                user=ssh['user'],cpus=resources['cpus'],memory_bytes=resources['memory_bytes'],
                network_interface=ssh['interface'],python_executable=ssh['python'])
            h=inv['hosts'][0];ip=h['advertised'].split(':')[0]
            if overlay:ip=wan_overlay.address(replica,overlay)
            h.update(replica=replica,advertised=f'{ip}:{ports["consensus"]}',control_port=ports['control'],
                ssh_connect_timeout_s=ssh['connect_timeout_s'],ssh_keepalive_s=ssh['keepalive_s'],ssh_keepalive_count=ssh['keepalive_count'])
            hosts.append(h)
        return hosts

    def _shared_preflight(self, leases):
        """Test the whole fleet, before launching even the first region."""
        from campaign_budget import Ledger
        demand = {}
        budget = leases[0].plan['campaign_budget']
        ledger = Ledger(budget['path'])
        with ledger.locked():
            state = ledger._load()
            if state['authorization_sha256'] != budget['authorization_sha256']:
                raise ValueError('aggregate budget authorization changed')
            available = ledger.summary(state)['available_fen']
        required = 0
        for lease in leases:
            p = lease.plan
            if lease.state['run_id'] not in state['leases']:
                required += cloud.reservation_fen(p)
            count = p['maximum_instances']
            per = min(count, p['shared_bandwidth']['eips_per_package'])
            groups = (lease.state.get('shared_network') or {}).get('groups', [])
            # A lost RPC response without an ID is charged against headroom
            # until reconciliation. Retrying must never allocate a new token.
            issued = sum(bool(e.get('id')) for group in groups for e in group['eips'])
            packages = sum(bool(group.get('id')) for group in groups)
            demand[p['region']] = (count-issued, (count+per-1)//per-packages, per)
        if required > available:
            raise ValueError('aggregate budget cannot cover every regional lease including metered traffic')
        report = alibaba_bandwidth_quotas.inspect(leases[0].plan['settings'], demand)
        cloud.save(self.root/'bandwidth-quotas.json', report)
        if not report['passed']:
            raise ValueError(', '.join(report['blockers']))

    def _overlay(self, hosts, leases, *, prepared=None):
        from common_sustained_remote import all_ok
        overlay=self.selected['overlay'];nonce=self.record['overlay_nonce'];iface=wan_overlay.identity(nonce)[0]
        def placement():
            return overlay_members(hosts, [(l.plan, l.state['instances']) for l in leases], overlay)
        members=placement()
        helper='/tmp/delugi-wan-helper-'+prep.sha(ROOT/'scripts/wan_overlay.py')+'.py'
        def rpc(h,action,**extra):
            request={'action':action,'nonce':nonce,'replica':h['replica'],'settings':overlay,**extra}
            return json.loads(prep.Connection(h).command([h['python_executable'],helper],
                input=json.dumps(request),text=True,capture_output=True,timeout=self.settings.data['timeouts']['install_s']).stdout)
        align = fleet_python.requires_alignment(self.nodes, (lease.plan for lease in leases))
        if prepared and prepared != set(range(self.nodes)):
            raise ValueError('incomplete regional package setup')
        def install(h):
            c=prep.Connection(h)
            if not prepared:
                aliyun_packages.install(c, h, self.root, align=align,
                                        timeout=self.settings.data['timeouts']['install_s'])
            c.upload(ROOT/'scripts/wan_overlay.py',helper)
            return rpc(h,'key')
        public=all_ok(hosts,install,'overlay preparation')
        if align:
            fleet_python.verify(hosts, self.root, nonce, nodes=self.nodes)
        def refresh(lease):
            lease.state = read(lease.path)
            if (lease.state['plan'] != lease.plan or not lease.state.get('inner_policy_drop')
                    or not lease.state.get('security_group')):
                raise ValueError('expected the isolated regional security group')
            lease._refresh()

        def authorize(lease):
            # A regional group needs the union of its hosts' inbound /32
            # sources. It drops intra-group traffic too. Never open local EIPs.
            local_ids={x['InstanceId'] for x in lease.state['instances']}
            peers=sorted(overlay_endpoint(lease.plan['region'], p)[1] for p in members.values()
                         if len(local_ids)>1 or p['instance_id'] not in local_ids)
            intent={'peers':peers,'port':overlay['port']}
            old=lease.state.get('benchmark_overlay')
            if old and old!=intent:raise ValueError('saved overlay firewall intent changed')
            lease.state['benchmark_overlay']=intent;cloud.save(lease.path,lease.state)
            m=lease.models;port=str(overlay['port'])
            permissions=[m.AuthorizeSecurityGroupRequestPermissions(ip_protocol='UDP',port_range=port+'/'+port,
                source_cidr_ip=ip+'/32',description='Delugi exact benchmark overlay peer') for ip in peers]
            for offset in range(0,len(permissions),100):
                guard = getattr(self, 'require_live', None)
                if guard:
                    guard()
                lease.call('authorize_security_group',m.AuthorizeSecurityGroupRequest(region_id=lease.plan['region'],
                    security_group_id=lease.state['security_group'],permissions=permissions[offset:offset+100]))

        # Pin the whole placement while independent SDK clients re-read their
        # resources. No firewall opens unless every region still matches.
        with ExitStack() as locks, ThreadPoolExecutor(max_workers=len(leases)) as pool:
            for lease in leases:
                locks.enter_context(cloud.lease_lock(lease.path))
            list(pool.map(refresh, leases))
            if placement() != members:
                raise ValueError('overlay placement changed during setup')
            list(pool.map(authorize, leases))
        def configure(h):
            peers=[]
            for replica, peer in members.items():
                if replica == h['replica']:
                    continue
                field, ip = overlay_endpoint(h['region'], peer)
                peers.append({'replica':replica,field:ip,'public_key':public[replica]['public_key']})
            return rpc(h,'configure',peers=peers)
        cloud.save(self.root/'overlay.json',all_ok(hosts,configure,'overlay configuration'))
        self.record['overlay_members_sha256']=contract.digest(members)
        for h in hosts:h['network_interface']=iface

    def remaining(self):
        record=self.load(expected_root=self.root)
        if record is None or record.get('closed'):raise ValueError('testbed is absent or closed')
        if not record['leases']:return float('inf')
        return (datetime.fromisoformat(record['expires_at'].replace('Z','+00:00'))-datetime.now(timezone.utc)).total_seconds()

    def _destroy_region(self, path):
        lease=cloud.Lease(path)
        deadline=time.monotonic()+self.settings.data['timeouts']['provision_s']
        while time.monotonic()<deadline:
            try:
                result=lease.destroy()
            except ValueError as error:
                # _refresh checks the shared ledger under a nonblocking lock.
                if str(error)!='another campaign budget operation is running':raise
                time.sleep(0.2)
                continue
            if result.get('closed'):return result
            time.sleep(self.settings.data['timeouts']['poll_s'])
        raise TimeoutError('owned deletion not confirmed; exact state retained')

    def action(self, action, *, expected_root=None):
        if action not in ('start','stop','destroy','info'):raise ValueError('unknown lifecycle action')
        self.base.mkdir(parents=True,exist_ok=True,mode=0o700)
        with cloud.lease_lock(self.base/'lifecycle'):
            if self.load(expected_root=expected_root) is None:return {'status':'absent'}
            if action=='info':return self.record
            self._check_lease_paths()
            results=[]
            failures=[]
            if action=='destroy':
                # Each region has its own SDK clients and lease lock. Initiate
                # every release promptly even if one provider call is slow.
                with ThreadPoolExecutor(max_workers=max(1, len(self.record['leases']))) as pool:
                    tasks=[pool.submit(self._destroy_region,path) for path in self.record['leases']]
                    for index,task in enumerate(tasks):
                        try:results.append(task.result())
                        except Exception as exc:
                            failures.append({'index':index,'error_type':type(exc).__name__})
            else:
                for path in self.record['leases']:
                    results.append(getattr(cloud.Lease(path),action)())
            if failures:
                self.record.update(status='cleanup_pending',cleanup_failures=failures)
                self.save()
                raise RuntimeError(f'cleanup pending for regional leases {failures}, reconcile saved ledgers')
            self.record.pop('cleanup_failures',None)
            if action=='destroy':self.record.update(closed=True,status='closed')
            elif action=='stop':self.record['status']='stopped'
            elif action=='start':self.record['status']='preparing'
            self.save()
            return {'status':action,'leases':results,'external_inventory_untouched':not self.record['leases']}
