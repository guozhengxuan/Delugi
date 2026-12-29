"""Exact native protocol endpoint selection over the existing scoped netem helper."""
from __future__ import annotations
import copy
import json
from concurrent.futures import ThreadPoolExecutor, wait
import timing_calibration
from remote_deployment import RemoteDeployment


# Each worker owns one SSH echo on one host. A role finishes its full ring
# before the next starts, keeping the 180 s echo lifetime local to that ring.
WAN_ECHO_WORKERS = 50


def observed_wan(settings):
    """Measure a WAN with an explicit fleet cap and no injected delay."""
    mode = (settings or {}).get('mode', 'controlled')
    if mode not in ('controlled', 'observed-wan-v1'):
        raise ValueError('unknown network execution mode')
    if mode == 'observed-wan-v1':
        rate = settings.get('rate_mbps')
        if (settings.get('delay_ms', 0) != 0 or settings.get('loss_percent', 0) != 0 or
                type(rate) is not int or not 1 <= rate <= 1000):
            raise ValueError('observed WAN requires zero injected delay/loss and an explicit provider bandwidth cap')
        return True
    return False


class NativeNetwork(RemoteDeployment):
    def __init__(self, plan, root, connections):
        hosts=copy.deepcopy(plan["hosts"])
        for host in hosts:
            peer=plan["endpoints"][host["replica"]]["peer"][0]
            host["advertised"]=f'{peer["ip"]}:{peer["port"]}'
            # Only the reusable network lifecycle is used; native launch/controls
            # are owned by remote_native, never by Delugi's runtime adapter.
            host["control_port"]=65000
        super().__init__({"schema":1,"hosts":hosts,"netem":plan["network"]})
        self.nonce=plan["nonce"];self.remote_directory=str(root/"controller/scripts")
        self.endpoints=plan["endpoints"];self.connections=connections
        self.aggregate=(plan.get('network') or {}).get('rate_mbps')
        self.skip_observation = plan.get("defer_verification") is True

    def egress_rpc(self,host,request):
        reply=json.loads(self.execute(host,['sudo','-n',self.remote_python(host),self.remote_directory+'/linux_egress.py'],
            input=json.dumps(request)).stdout)
        if reply.get('ok') is not True:raise RuntimeError(reply.get('error','owned egress helper failed'))
        return reply['result']

    def configure_network(self):
        if observed_wan(self.inventory.get('netem')):
            if getattr(self, 'skip_observation', False):
                if any(h.get('egress_policy') == 'gcp-cross-region-htb' for h in self.hosts.values()):
                    raise ValueError('capture-only network mode is for Aliyun')
                self.network_evidence.update(backend='observed-provider-wan-v1',
                    settings=self.inventory['netem'], observed_rtt=None,
                    synthetic_network_changes=False, bandwidth_calibrated=False,
                    bandwidth_scope='declared provider public-egress cap, no probe')
                return self.network_evidence
            echoes = []
            try:
                if hasattr(self, 'endpoints'):
                    measured = self._observe_wan_roles()
                else:
                    # The streaming deployment shares this method and has
                    # one advertised endpoint with its own echo lifecycle.
                    echoes = self.start_echoes('observed-wan')
                    measured = self.calibrate_ring()
                self.calibration_records(measured)
                self.network_evidence.update(backend='observed-provider-wan-v1',
                    settings=self.inventory['netem'], observed_rtt=measured,
                    synthetic_network_changes=False, bandwidth_calibrated=False,
                    bandwidth_scope='declared provider public-egress cap; includes overlay overhead and host traffic')
                if any(h.get('egress_policy') == 'gcp-cross-region-htb' for h in self.hosts.values()):
                    if not all(h.get('egress_policy') == 'gcp-cross-region-htb' for h in self.hosts.values()):
                        raise ValueError('mixed observed WAN cap policies')
                    self.network_evidence.update(backend='observed-gcp-vpc-wan-v1',
                        bandwidth_scope='one physical HTB class per sender across cross-region VPC peer IPs '
                                        'including WireGuard overhead, excluding local peers and controller SSH',
                        fleet_shaper='preconfigured', qualification='see fleet bandwidth report')
                return self.network_evidence
            finally:
                self.stop_echoes(echoes)
        if self.aggregate is None:return super().configure_network()
        settings=self.inventory['netem'];echoes=[]
        try:
            echoes=self.start_echoes('before');self.network_evidence['before']=self.calibrate_ring()
            baseline=self.calibration_records(self.network_evidence['before'])
            for i,host in self.hosts.items():
                request={'action':'configure','nonce':self.nonce,'interface':host['network_interface'],
                    'peers':[p for j,other in self.hosts.items() if j!=i for p in self.protocol_endpoints(other)],
                    'local_ports':[p['port'] for p in self.protocol_endpoints(host)],
                    'delay_ms':settings.get('delay_ms',0),'rate_mbps':self.aggregate}
                self.netem_hosts.append(host)
                installed=self.egress_rpc(host,request)
                if installed.get('phase')!='active' or not installed.get('tree'):raise RuntimeError('aggregate egress installation unconfirmed')
                self.network_evidence.setdefault('configuration',{})[i]=installed
            self.network_evidence['configured']=self.calibrate_ring()
            active=self.calibration_records(self.network_evidence['configured'])
            checks=[{'source':edge[0],'destination':edge[1],'protocol_role_index':edge[2],
                **timing_calibration.addition(baseline[edge]['median'],active[edge]['median'],settings.get('delay_ms',0))} for edge in sorted(baseline)]
            self.network_evidence.update(backend='Linux_tc_aggregate_protocol_egress',settings=settings,calibration=checks,
                bandwidth_scope='one shared class per validator across all protocol peers and roles, including ACKs',
                bandwidth_calibrated=False,loaded_delay_calibrated=False)
            if not all(c['addition_matches'] for c in checks):raise RuntimeError('aggregate egress delay calibration failed')
            return self.network_evidence
        except BaseException:
            self.clear_network(verify_after=False);raise
        finally:self.stop_echoes(echoes)

    def clear_network(self,verify_after=True):
        if observed_wan(self.inventory.get('netem')):
            if self.netem_hosts:
                raise RuntimeError('observed WAN unexpectedly owns synthetic queues')
            self.network_evidence['cleanup'] = {'synthetic_network_changes': False}
            return self.network_evidence['cleanup']
        if self.aggregate is None:return super().clear_network(verify_after)
        results={};errors=[];had=bool(self.netem_hosts)
        for host in self.netem_hosts:
            try:
                self.network_evidence.setdefault('final_status',{})[host['replica']]=self.egress_rpc(host,{'action':'status','nonce':self.nonce})
            except Exception as error:self.network_evidence.setdefault('final_status_errors',{})[host['replica']]=str(error)
            try:
                result=self.egress_rpc(host,{'action':'clear','nonce':self.nonce});results[host['replica']]=result
                if result.get('phase')!='cleared' or result.get('cleanup',{}).get('restored_default') is not True:raise RuntimeError('aggregate queue restoration unconfirmed')
            except Exception as error:errors.append(str(error))
        self.network_evidence['cleanup']=results
        if errors:raise RuntimeError('; '.join(errors))
        self.netem_hosts=[]
        if verify_after and had and self.network_evidence.get('before'):
            echoes=self.start_echoes('after')
            try:
                self.network_evidence['after_cleanup']=self.calibrate_ring()
                before=self.calibration_records(self.network_evidence['before']);after=self.calibration_records(self.network_evidence['after_cleanup'])
                checks=[{'edge':edge,'restored':timing_calibration.restored(before[edge]['median'],after[edge]['median'])} for edge in before]
                self.network_evidence['cleanup_calibration']=checks
                if not all(c['restored'] for c in checks):raise RuntimeError('peer RTT failed to return to baseline')
            finally:self.stop_echoes(echoes)
        return results

    def protocol_endpoints(self,host):
        return self.endpoints[host["replica"]]["peer"]

    def execute(self,host,arguments,*,input=None,timeout=60,check=True):
        result=self.connections[host["replica"]].command(arguments,input=input,text=True,capture_output=True,timeout=timeout)
        self.commands.append({"host":host["ssh"],"arguments":arguments,"returncode":result.returncode})
        return result

    def role_addresses(self,role):
        for host in self.hosts.values():
            peer=self.protocol_endpoints(host)[role]
            host["advertised"]=f'{peer["ip"]}:{peer["port"]}'

    def _wan_role_count(self):
        roles = len(self.protocol_endpoints(self.hosts[0]))
        if (not 1 <= roles <= 3 or not 4 <= len(self.hosts) <= 50 or
                any(len(self.protocol_endpoints(host)) != roles for host in self.hosts.values())):
            raise ValueError('invalid native WAN committee or role population')
        return roles

    def _observe_wan_roles(self):
        roles = self._wan_role_count()
        measured = []
        try:
            for role in range(roles):
                self.role_addresses(role)
                measured.extend(self._observe_wan_ring(role))
        finally:
            self.role_addresses(0)
        return measured

    def _observe_wan_ring(self, role):
        # Reuse the nonce, pinned SSH arguments, readiness handshake and
        # PID-start guarded cleanup from the existing single-host worker.
        echoes = [None] * len(self.hosts)

        def start(host):
            worker = copy.copy(self)
            replica = host['replica']
            worker.hosts = {replica: host}
            echoes[replica] = RemoteDeployment.start_echoes(worker, f'observed-wan-role{role}')[0]

        def stop(echo):
            try:
                self.stop_echoes([echo])
            except Exception as error:
                return str(error)

        with ThreadPoolExecutor(max_workers=min(len(self.hosts), WAN_ECHO_WORKERS)) as pool:
            starts = []
            try:
                for host in self.hosts.values():
                    starts.append(pool.submit(start, host))
                for future in starts:
                    future.result()
                return [dict(row, protocol_role_index=role) for row in super().calibrate_ring()]
            finally:
                # Wait even for starts finishing after an earlier failure.
                # Drain every stop before reporting any cleanup errors.
                wait(starts)
                errors = [error for error in pool.map(stop, filter(None, echoes)) if error]
                if errors:
                    raise RuntimeError('; '.join(errors))

    def calibration_records(self, rows):
        if not observed_wan(self.inventory.get('netem')):
            return super().calibration_records(rows)
        roles, count = self._wan_role_count(), len(self.hosts)
        if not isinstance(rows, list) or len(rows) != count * roles:
            raise ValueError('native WAN calibration lacks complete role rings')
        # The shared validator limits one submission to 93 rows. At n=50
        # three roles have 150 edges. Validate each complete role separately.
        grouped = [[] for _ in range(roles)]
        for row in rows:
            role = row.get('protocol_role_index') if isinstance(row, dict) else None
            if type(role) is not int or not 0 <= role < roles:
                raise ValueError('invalid native WAN role index')
            grouped[role].append(row)
        result = {}
        for role, group in enumerate(grouped):
            expected = {(i, (i + 1) % count, role) for i in range(count)}
            result.update(timing_calibration.edge_records(group, expected, require_roles=True))
        return result

    def start_echoes(self,phase):
        echoes=[]
        try:
            for role in range(len(self.endpoints[0]["peer"])):
                self.role_addresses(role)
                echoes+=super().start_echoes(phase+"-role"+str(role))
            return echoes
        except BaseException:
            self.stop_echoes(echoes);raise
        finally:self.role_addresses(0)

    def calibrate_ring(self):
        result=[]
        try:
            for role in range(len(self.endpoints[0]["peer"])):
                self.role_addresses(role)
                result += [dict(row,protocol_role_index=role) for row in super().calibrate_ring()]
        finally:self.role_addresses(0)
        return result
