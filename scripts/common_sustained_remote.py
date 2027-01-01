"""Shared-service sustained adapters on published, independently owned hosts.

Uses the same workload/verifiers as local runs. Each Raptr host chooses its own
monotonic epoch after the whole committee is ready. Signed configuration files
are never rewritten to make remote evidence look like a local run.
"""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
from threading import Event
import time
import uuid

import adaptive_drain
import aliyun_bench as cloud
import common_cloud_worker as worker
import deployment_prepare as prep
import failure_logs
import evidence_progress as evidence_policy
import runtime_evidence
import run_raptr_sustained as raptr
import run_sustained as delugi
from remote_deployment import RemoteDeployment
from native_network import NativeNetwork, observed_wan


def _publication(resolved, defer):
    from robustness import wan_publication
    e = resolved['effective']
    if 'publication_test' not in e:
        return None
    d = e['duration']
    if (defer or resolved['case'] != 'healthy' or d.get('warmup_s', 0) or d['drain_s'] <= 5
            or resolved['protocol'] not in ('delugi','raptr')):
        raise ValueError('publication tests require all validators and synchronous full evidence')
    return wan_publication.validate(e['publication_test'], resolved['nodes'],
                                    resolved['protocol'], d['measure_s'] * 1_000_000)


def _raptr_publications(output, plan, n, nonce):
    from robustness import wan_publication
    target = output/'publication'
    raw = wan_publication.schedule(plan, n, 'raptr')
    target.mkdir(mode=0o700)
    (target/'schedule.txt').write_bytes(raw)
    for i in range(n):
        files = output/f'host-{i}'/'files'
        receipt = json.loads((files/'request.json').read_bytes())
        if (receipt['nonce'] != nonce or receipt['protocol'] != 'raptr' or receipt['replica'] != i
                or receipt['publication_test'] != plan
                or receipt['publication_schedule_sha256'] != hashlib.sha256(raw).hexdigest()):
            raise ValueError('wrong Raptr publication receipt')
        wan_publication.merge_member(target, files/'publication', i, raw)
    return wan_publication.verify(target, plan, n, 'raptr')


def network_settings(effective, mode='controlled'):
    result = {'delay_ms': effective['network']['added_one_way_delay_ms'],
              'rate_mbps': effective['network']['validator_egress_mbps']}
    if mode != 'controlled':
        result['mode'] = mode
    observed_wan(result)  # Reject unknown modes or a silently ignored delay.
    return result


def every(hosts, function):
    """Dispatch the whole committee concurrently and inspect every completion."""
    values, errors = {}, {}
    with ThreadPoolExecutor(max_workers=len(hosts)) as pool:
        futures={pool.submit(function,h):h['replica'] for h in hosts}
        for future in as_completed(futures):
            i=futures[future]
            try:values[i]=future.result()
            except Exception as error:errors[i]=f'{type(error).__name__}: {error}'
    return values,errors


def all_ok(hosts, function, label):
    values,errors=every(hosts,function)
    if errors:raise RuntimeError(f'{label}: {errors}')
    return values


def _poll_raptr(hosts, check, label, *, timeout, interval):
    """Cancel peer polling on a definitive failure, then join every in-flight RPC."""
    stopped = Event()
    deadline = time.monotonic() + timeout

    def poll(host):
        try:
            while not stopped.is_set():
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'Raptr {label} deadline')
                value = check(host)
                if value is not None:
                    return value
                stopped.wait(min(interval, max(0, deadline - time.monotonic())))
        except BaseException:
            # all_ok still propagates the cause. No outstanding worker may
            # race the abort RPC or act on the next trial's connections.
            stopped.set()
            raise

    return all_ok(hosts, poll, label)


def _raptr_verification_failure(replica, error):
    """Classify the worker traceback without persisting command lines or remote text."""
    # This is the SSH/RPC status. A worker can exit 1 after a native verifier
    # failure without revealing the verifier's exit status or underlying cause.
    code = error.returncode if isinstance(error, subprocess.CalledProcessError) else None
    if type(code) is not int or not -255 <= code <= 255:
        code = None
    tail = getattr(error, 'stderr', None)
    tail = tail[-8192:] if isinstance(tail, (str, bytes)) else ''
    if isinstance(tail, bytes):
        tail = tail.decode('utf-8', errors='replace')
    last = tail.rstrip().split('\n')[-1]
    if isinstance(error, (ValueError, RuntimeError)) and error.args and isinstance(error.args[0], str):
        last = error.args[0][:8192]
    last = last.removeprefix('ValueError: ').removeprefix('RuntimeError: ')

    stage = 'verify_rpc'
    tag = re.fullmatch(r'RAPTR_VERIFY_(NATIVE|TRACE|SUMMARY)(?::EXIT=(-?[0-9]{1,3}))?', last)
    if tag:
        stage = {'NATIVE': 'native_receipt', 'TRACE': 'latency_trace', 'SUMMARY': 'local_summary'}[tag[1]]
        if tag[1] == 'NATIVE' and tag[2] and 0 < abs(int(tag[2])) <= 255:
            return dict(replica=replica, stage=stage, rpc_exit=code,
                        native_exit=int(tag[2]), reason='native_verifier_failed')
        # A tagged worker may chain a more specific, known Python error.
        cause, sep, _ = tail.rpartition('\n\nThe above exception was the direct cause')
        if sep:
            last = cause.split('\n')[-1].removeprefix('ValueError: ')
    elif 'replica_evidence.py"' in tail:
        stage = 'local_summary'
    elif 'raptr_latency_decomposition.py"' in tail or 'raptr_trace.py"' in tail:
        stage = 'latency_trace'
    elif '--verify-workload-ledger' in tail:
        stage = 'native_receipt'

    if isinstance(error, (subprocess.TimeoutExpired, TimeoutError)) or last.startswith(
            ('subprocess.TimeoutExpired:', 'TimeoutError:')):
        reason = 'timeout'
    elif isinstance(error, MemoryError) or last == 'MemoryError' or last.startswith('MemoryError:'):
        reason = 'memory_error'
    elif '[Errno 28]' in last or 'database or disk is full' in last:
        reason = 'storage_full'
    elif code in (-9, 137):
        reason = 'killed'  # Insufficient evidence to infer an out-of-memory kill.
    elif code == 255:
        reason = 'ssh_failure'
    elif last in ('native signed-receipt verifier failed', 'native verifier executable changed',
                  'invalid native certificate', 'native receipt verification requires completed owned cleanup'):
        stage, reason = 'native_receipt', last
    elif last in ('missing Raptr progress through round four', 'Raptr origin totals differ from signed receipt',
                  'Raptr signer, configuration or replay mismatch', 'traffic snapshot clock/window mismatch',
                  'incomplete origin or premature censoring', 'request outside offered window',
                  'invalid rejection time'):
        stage, reason = 'local_summary', last
    elif last in ('invalid or duplicate credited output', 'completed request lacks credited output',
                  'request and output endpoints disagree', 'incomplete or mismatched latency trace',
                  'receipt-bound latency source changed or was only partially read'):
        stage, reason = 'latency_trace', last
    elif last in ('RPC reply exceeds bound', 'journal is absent, linked or oversized',
                  'journal is oversized or truncated'):
        reason = last
    elif isinstance(error, json.JSONDecodeError):
        reason = 'invalid_rpc_json'
    else:
        reason = 'stage_failed' if tag else 'unclassified'
    return dict(replica=replica, stage=stage, rpc_exit=code, reason=reason)


def _verify_raptr_hosts(hosts, rpc, result, *, local_summary=False, warmup_us=0):
    label = 'Raptr local verification' if local_summary else 'typed receipt verification'
    options = {'local_summary': True} if local_summary else {}
    if warmup_us:
        options['warmup_us'] = warmup_us

    def verify(host):
        try:
            return rpc(host, 'verify', **options), None
        except Exception as error:
            return None, _raptr_verification_failure(host['replica'], error)

    replies = all_ok(hosts, verify, label)
    failures = [failure for _, failure in replies.values() if failure is not None]
    if failures:
        result['verification_failures'] = sorted(failures, key=lambda f: f['replica'])
        raise RuntimeError(f"{label}: {result['verification_failures']}")
    return {i: reply for i, (reply, _) in replies.items()}


def _require_raptr_progress(result, replicas, summaries):
    """Keep insufficient progress distinct from a failed evidence check."""
    highest = {str(i): s['highest_round'] for i, s in zip(replicas, summaries, strict=True)}
    if any(type(r) is not int or r < 0 for r in highest.values()):
        raise ValueError('invalid Raptr round evidence')
    stalled = [i for i in replicas if highest[str(i)] < 4]
    result['raptr_progress'] = dict(highest_round=highest, below_round_four=stalled)
    if stalled:
        # This gate runs only after every receipt and the merged evidence pass.
        # A shortfall stays a failed trial, with no throughput or latency credit.
        result['failure_kind'] = 'raptr_round_shortfall'
        raise ValueError(f'missing Raptr progress through round four on replicas {stalled}')


def _receive_publications(tmp, hosts, connect, metadata, consume):
    """Fetch only the authorized Delugi publication streams and validate restored members."""
    import evidence_dedup as dedup
    import native_capture
    import tempfile
    jobs = {}
    for host in hosts:
        i = host['replica']
        connection = connect(host)
        command = [connection.python(), '-B',
                   host['artifact']['directory']+'/source/scripts/common_capture.py']
        jobs[i] = (connection, command, metadata(i), 300)
    if not dedup.enabled([job[0] for job in jobs.values()]):
        def receive(host):
            i = host['replica']
            transfer = native_capture.download(tmp, i, *jobs[i])
            with native_capture.extracted(tmp, i, transfer, jobs[i][2]) as (root, _):
                return consume(root, i, transfer)
        return all_ok(hosts, receive, 'Delugi publication capture')
    transfers = dedup.collect(tmp, 'delugi', jobs)
    with dedup.replay(tmp, transfers) as archive:
        def restore(host):
            i = host['replica']
            with tempfile.TemporaryDirectory(dir=tmp) as member:
                archive.extract(i, Path(member), jobs[i][2])
                return consume(Path(member), i, transfers[i])
        return all_ok(hosts, restore, 'Delugi publication capture')


class DelugiDeployment(RemoteDeployment):
    """Existing Delugi streaming control plus the shared aggregate egress tree."""
    def __init__(self, inventory):
        super().__init__(inventory)
        self.publication_test = None
        self.opening = False
        self.aggregate=self.inventory['netem']['rate_mbps']
        self.shared_storage=True
    egress_rpc=NativeNetwork.egress_rpc
    configure_network=NativeNetwork.configure_network
    clear_network=NativeNetwork.clear_network

    def run_request(self, replica):
        request = super().run_request(replica)
        if self.publication_test is not None:
            request['publication_schedule_sha256'] = self.schedule_sha256
        return request

    def prepare(self, config, directory):
        if self.publication_test is not None:
            from robustness import wan_publication
            raw = wan_publication.schedule(self.publication_test, len(self.hosts), 'delugi')
            self.schedule_sha256 = hashlib.sha256(raw).hexdigest()
            path = Path(directory)/'publication-schedule.txt'
            with path.open('xb') as stream:
                stream.write(raw)
            controller = super().prepare(config, directory)
            def install(host):
                dest = self.remote_directory+'/publication'
                self.execute(host, ['mkdir', '-m', '700', dest])
                self.upload(host, path, dest+'/schedule.txt')
            all_ok(self.hosts.values(), install, 'Delugi publication staging')
            return controller
        if not getattr(self, 'defer_verification', False):
            return super().prepare(config, directory)
        # Share one authenticated session per host for short setup commands.
        # The trial's long-lived control tunnels own separate connections.
        with cloud.campaign_connections() as connect:
            self._setup_connections = connect
            try:
                return super().prepare(config, directory)
            finally:
                self._setup_connections = None

    def collect_publications(self, output):
        import native_capture
        import tempfile
        from robustness import wan_publication
        n = len(self.hosts)
        raw = wan_publication.schedule(self.publication_test, n, 'delugi')
        target = output/'publication'
        target.mkdir(mode=0o700)
        (target/'schedule.txt').write_bytes(raw)
        with cloud.campaign_connections() as connect, tempfile.TemporaryDirectory(dir=output) as tmp:
            def metadata(i):
                return dict(protocol='delugi', nonce=self.nonce, replica=i,
                            publication_schedule_sha256=self.schedule_sha256)
            def consume(root, i, transfer):
                return wan_publication.merge_member(target, root, i, raw)
            _receive_publications(Path(tmp), self.hosts.values(), connect, metadata, consume)
        return wan_publication.verify(target, self.publication_test, n, 'delugi')

    def control_command(self, host, arguments):
        if getattr(self, '_setup_connections', None):
            return self._setup_connections(host).argv(arguments)
        return super().control_command(host, arguments)

    def evidence_shards(self, origins, snapshots=None, frozen_at=None):
        if snapshots is not None:
            self.frozen_rows = {i: snapshots[i]['executed_count'] for i in origins}
        def invoke(host):
            i = host['replica']
            script = host['artifact']['directory']+'/source/scripts/delugi_origin.py'
            command = [self.remote_python(host), '-B', script, self.remote_directory+'/config.json']
            data = None
            if snapshots is not None:
                command += ['collect', str(i)]
                snapshot = {k:snapshots[i][k] for k in ('load','elapsed_us','executed_count','batch_output_identity')
                            if k in snapshots[i]}
                data = json.dumps(dict(snapshot=snapshot, frozen_at=frozen_at[i]))
            else:
                command += ['verify', str(i), host['binary']['path']]
            policy = evidence_policy.limits(self.frozen_rows[i])
            # The verify RPC also performs local origin reduction after native replay.
            deadline = policy['rpc_s'] + (policy['finalize_s'] if snapshots is None else 0)
            return json.loads(self.execute(host, command, input=data, timeout=deadline).stdout)
        return all_ok([self.hosts[i] for i in origins], invoke, 'Delugi replica evidence')

    def download_shards(self, origins, output):
        from common_capture import download_job
        import native_capture
        with cloud.campaign_connections() as connect:
            jobs = {i: download_job(self.hosts[i], connect(self.hosts[i]), 'delugi', self.nonce,
                                    evidence_policy.limits(self.frozen_rows[i])['rpc_s']) for i in origins}
            return native_capture.download_group(output, 'delugi', jobs)

    def origin_stages(self, origins, snapshots, warmup, duration):
        def collect(host):
            i = host['replica']
            start = snapshots[i]['load']['start_elapsed_us']
            script = host['artifact']['directory']+'/source/scripts/delugi_origin.py'
            command = [self.remote_python(host), '-B', script, self.remote_directory+'/config.json',
                       str(i), str(start+round(warmup*1e6)), str(start+round((warmup+duration)*1e6))]
            if self.publication_test and self.publication_test['kind'] == 'delay':
                command.append(str(self.publication_test['sender']))
            elif self.opening:
                command.append('--opening')
            report = json.loads(self.execute(host, command, timeout=evidence_policy.limits(snapshots[i]['executed_count'])['rpc_s']).stdout)
            if report['replica'] != i:
                raise ValueError('Delugi stage report belongs to another host')
            return report
        values = all_ok([self.hosts[i] for i in origins], collect, 'local Delugi stage reduction')
        if self.publication_test and self.publication_test['kind'] == 'delay':
            self.publication_inputs = [values[i].pop('publication_inputs') for i in origins]
        return [values[i] for i in origins]


def run_delugi(resolved, inventory, verifier, output, *, network_mode='controlled', persist_result=True, defer_verification=False):
    from compact_campaign import delugi_compression, delugi_compact_vote
    from run_network import verify_shared_delugi_build, archive_shared_delugi_build
    from spec_provenance import archive_current_spec as archive_spec, verify_spec_unchanged
    publication = _publication(resolved, defer_verification)
    compression=delugi_compression(resolved)
    compact_vote=delugi_compact_vote(resolved)
    output=Path(output);output.mkdir(mode=0o700,parents=True,exist_ok=False)
    binary=Path(verifier['binary']);receipt=Path(verifier['build_receipt'])
    verify_shared_delugi_build(binary,receipt,delugi.STORAGE_PROFILES[1])
    artifact=archive_shared_delugi_build(binary,receipt,output/'artifact',delugi.STORAGE_PROFILES[1])
    spec=resolved['requested']['specification']
    # This is the selected archived specification, not the current paper draft.
    e=resolved['effective'];hosts=copy.deepcopy(inventory)
    selected=archive_spec(prep.ROOT/spec['manifest'],output/'specification',prep.ROOT/spec['paper_repository'],
                          ordering_mode=e['ordering_mode'],nodes=resolved['nodes'])
    if 'committee' in selected.get('ordering', {}):
        expected = selected['ordering']
        if compact_vote:
            expected = dict(expected, evaluation_role='experimental_compact_vote')
        members = [h['replica'] for h in hosts['hosts']]
        if (sorted(members) != list(range(resolved['nodes']))
                or any(e.get(k) != expected[k] for k in ('committee','resource_profile','history_lag',
                                                        'exclusion','evaluation_role'))):
            raise ValueError('Delugi committee differs from the reviewed extension or inventory')
    hosts['netem']=network_settings(e, network_mode)
    for h in hosts['hosts']:
        h['binary']={'path':h['artifact']['directory']+'/node','sha256':h['artifact']['binary_sha256']}
    case=resolved['case'];fault={}
    if case=='missing-data':fault=dict(fault_replica=0,fault_after=0,fault_duration=e['duration']['measure_s'],fault_peers=[1],
        fault_batches=3,fault_batch_transactions=1,fault_payload_bytes=e['useful_transaction_bytes'])
    deployment=DelugiDeployment(hosts)
    deployment.publication_test = publication
    deployment.opening = e.get('silent_window', False)
    deployment.defer_verification = deployment.skip_observation = defer_verification
    result=delugi.run_trial(binary,output/'trial',e['total_honest_input_tps'],e['duration'].get('warmup_s',0),e['duration']['measure_s'],
        useful_bytes=e['useful_transaction_bytes'],batch_ms=e['batching']['max_wait_ms'],
        max_batch_transactions=e['batching']['max_transactions'],bound_ms=e['timing']['Delta_ms'],
        drain_seconds=e['duration']['drain_s'],nodes=resolved['nodes'],resource_profile=e['resource_profile'],
        global_arrivals=True,silent_first_leader=case=='silent-first-leader',
        causal_trace=e.get('causal_trace'),ordering_mode=e['ordering_mode'],specification=selected,
        proposal_compression=compression,compact_vote=compact_vote,
        storage_profile=delugi.STORAGE_PROFILES[1],
        deployment=deployment,transport=e.get("transport"),
        arrival_queue_capacity=e.get("arrival_queue_capacity",65536),**fault)
    result['artifact']=artifact;result['specification']=selected
    if publication is not None and result.get('status') == 'passed':
        try:
            result['publication_evidence'] = deployment.collect_publications(output)
            if publication['kind'] == 'delay':
                result['publication_inputs'] = deployment.publication_inputs
        except Exception as exc:
            result.update(status='failed', error=f'publication capture: {exc}')
    if defer_verification:
        result['nonce'] = deployment.nonce
    replicas = set(range(resolved['nodes']))
    children = {c['id']: c for c in result.get('children', [])}
    machine = result.get('deployment', {}).get('machines', {})
    closed = result.get('deployment_cleanup', {})
    if result.get('status') == 'failed':
        failed = {i: c['exit_code'] for i, c in children.items()
                  if type(c.get('exit_code')) is int and c['exit_code'] != 0}
        # The SSH status alone can also denote a disconnected tunnel.
        native = {}
        for i, code in failed.items():
            if children[i].get('exit_before_cleanup') != code:
                continue
            summary = machine.get(i, {}).get('resource_summary', {})
            if not isinstance(summary, dict):
                continue
            exit_code = summary.get('exit_code')
            if (type(exit_code) is int and exit_code != 0 and code in (exit_code, exit_code % 256)
                    and not summary.get('timed_out') and summary.get('native_exit_code', exit_code) == exit_code):
                native[i] = exit_code
        if native:
            result['process_failures'] = native
        failure_logs.collect(output, result, (set(failed) | (replicas - children.keys())) or replicas,
                             local=('node.stderr', lambda i: failure_logs.tail(output, f'trial/replica-{i}.stderr')))
    if (set(children) == set(machine) == replicas and closed.get('tunnels_closed') is True
            and closed.get('nonce') == deployment.nonce == result['deployment'].get('nonce')
            and all(type(children[i].get('exit_code')) is int
                    and failure_logs.stopped(machine[i].get('resource_summary', {}), deployment.nonce)
                    for i in replicas)):
        alignment = result.get('load_start_alignment', {})
        samples = alignment.get('replicas', [])
        acks = alignment.get('acknowledgments', [])
        started = (len(acks) == len(samples) == len(replicas)
                   and {a['replica'] for a in acks} == replicas
                   and all(a['replica'] == sample['replica']
                           and a['accepted_start_unix_us'] == sample['requested_start_unix_us']
                           for a, sample in zip(acks, samples)))
        if started:
            phase = ('postprocess' if result.get('status') in ('passed', 'captured') else
                     'verification' if 'drain_seconds' in result else 'workload')
            failure_logs.confirm_cleanup(result, replicas, deployment.network_evidence,
                                         protocol='delugi', phase=phase)
        elif result.get('status') == 'failed':
            if alignment:
                result['startup_failure'] = 'incomplete or inconsistent accepted load epochs'
            failure_logs.confirm_cleanup(result, replicas, deployment.network_evidence)
    if result.get('status') != 'captured':
        verify_shared_delugi_build(binary,receipt,delugi.STORAGE_PROFILES[1])
        verify_spec_unchanged(selected)
    # archive_spec records its source identities; the campaign also revalidates
    # the selected snapshot before every trial.
    if persist_result:
        import trial_storage
        trial_storage.write_result(output/'result.json', result)
    return result


def _raptr_exports(selected, connections, nonce, output, sample):
    """Collect full replay inputs after live verification, including every distinct batch."""
    import evidence_dedup as dedup
    ids = [h['replica'] for h in selected]
    options = {i: runtime_evidence.log_options(sample is not None and i not in sample['selected_replicas'])
               for i in ids}
    if not dedup.enabled([connections[i] for i in ids]):
        def collect_host(host):
            i = host['replica']
            return connections[i].collect(nonce, output/f'host-{i}', compact=True, **options[i])
        return all_ok(selected, collect_host, 'evidence export')
    jobs = {}
    for host in selected:
        i = host['replica']
        connection = connections[i]
        command = [connection.python(), host['artifact']['directory']+'/source/scripts/common_cloud_worker.py']
        request = dict(action='export', nonce=nonce, compression='gzip', **options[i])
        jobs[i] = (connection, command, request, 900)
    transfers = dedup.collect(output, 'raptr', jobs)
    with dedup.replay(output, transfers) as archive:
        def restore(host):
            i = host['replica']
            directory = output/f'host-{i}'
            directory.mkdir(mode=0o700)
            target = directory/'files'
            target.mkdir(mode=0o700)
            limit = 16 * 1024**3
            if transfers[i]['archive_bytes'] > limit + 8 * 1024**2:
                raise ValueError('collected evidence exceeds pilot bound')
            meta = dict(nonce=nonce, format='common-sustained-evidence-v1', **options[i])
            record = archive.extract(i, target, meta, max_files=100, max_payload_bytes=limit)
            cloud.save(directory/'collection.json', record)
            return record
        return all_ok(selected, restore, 'evidence export')


def run_raptr(resolved, inventory, output, connection_factory=cloud.Connection, *, network_mode='controlled',
              log_sample_hosts=None, persist_result=True, defer_verification=False):
    publication = _publication(resolved, defer_verification)
    if connection_factory is cloud.Connection:
        with cloud.campaign_connections() as factory:
            return run_raptr(resolved, inventory, output, factory, network_mode=network_mode,
                             log_sample_hosts=log_sample_hosts, persist_result=persist_result, defer_verification=defer_verification)
    output=Path(output);output.mkdir(mode=0o700,parents=True,exist_ok=False)
    hosts=copy.deepcopy(inventory['hosts']);n=resolved['nodes'];e=resolved['effective']
    if len(hosts)!=n or n not in worker.SHARED_COMMITTEES:raise ValueError('exact sustained committee required')
    nonce=uuid.uuid4().hex;root=worker.root_for(nonce)
    case={'missing-data':'missing-payload-recovery'}.get(resolved['case'],resolved['case'])
    sample = runtime_evidence.log_sample(output.name, n, case, log_sample_hosts)
    warmup = e['duration'].get('warmup_s',0)
    config=raptr.make_config(root,nodes=n,rate=e['total_honest_input_tps'],duration_ms=(warmup+e['duration']['measure_s'])*1000,
        drain_ms=e['duration']['drain_s']*1000,useful_bytes=e['useful_transaction_bytes'],
        delta_ms=e['timing']['Delta_ms'],case=case,addresses=[h['advertised'] for h in hosts],
        transport=e.get('transport'),node_options=e.get('node_options'))
    config.update(run_id=nonce+nonce,key_directory=str(root/'keys'),output_directory=str(root/'replicas'),
        arm_path=str(root/'arm.json'),addresses=[h['advertised'] for h in hosts],
        deployment_profile=worker.raptr_private_profile(n))
    raw=json.dumps(config,sort_keys=True)+'\n';config_hash=cloud.hashlib.sha256(raw.encode()).hexdigest()
    (output/'config.json').write_text(raw)
    correct=[i for i in range(n) if not (case=='silent-first-leader' and i==1)]
    connections={h['replica']:connection_factory(h) for h in hosts}
    selected=[h for h in hosts if h['replica'] in correct]
    result={'schema':1,'status':'failed','nonce':nonce,'correct_replicas':correct,
        'configuration_sha256':config_hash,'comparison_eligible':False,'cleanup':{}}
    requests={};network=None
    policy = evidence_policy.limits(evidence_policy.population(config))
    result['evidence_limits'] = policy
    def rpc(h,action,**fields):
        if action == 'verify':
            fields['frozen_workload_rows'] = policy['rows']
        return connections[h['replica']].rpc({'action':action,'nonce':nonce,**fields})
    try:
        result['preflight']=all_ok(hosts,lambda h:connections[h['replica']].preflight(),'common publication')
        keys=rpc(hosts[0],'keygen',protocol='raptr',artifact=hosts[0]['artifact']['directory'],
            binary_sha256=hosts[0]['artifact']['binary_sha256'],nodes=n,evaluation_profile=worker.COMPACT)
        public=output/'public';public.mkdir(mode=0o700)
        for name in ('committee.json','genesis-ledger.bcs'):(public/name).write_bytes(bytes.fromhex(keys['files_hex'][name]))
        for h in hosts:
            i=h['replica'];a=h['artifact']
            requests[i]={'evaluation_profile':worker.COMPACT,'protocol':'raptr','replica':i,
                'artifact':a['directory'],'binary_sha256':a['binary_sha256'],'config_text':raw,
                'configuration_sha256':config_hash,'budget':h['budget'],'timeout_seconds':max(600, 420 + policy['finalize_s']),
                'keys_hex':{name:keys['files_hex'][name] for name in (f'key-{i}.json','committee.json','genesis-ledger.bcs')}}
            if publication is not None:
                requests[i]['publication_test'] = publication
        # NativeNetwork runs its helpers and writes echo state under controller/scripts.
        if not defer_verification:
            all_ok(hosts, lambda h: rpc(h, 'stage-raptr-network', artifact=h['artifact']['directory']),
                   'Raptr network helpers')
        endpoints=[{'replica':h['replica'],'peer':[{'ip':h['advertised'].rsplit(':',1)[0],
            'port':int(h['advertised'].rsplit(':',1)[1])}]} for h in hosts]
        # NativeNetwork requires declared binary metadata for inventory validation.
        for h in hosts:h['binary']={'path':h['artifact']['directory']+'/node','sha256':h['artifact']['binary_sha256']}
        network=NativeNetwork({'hosts':hosts,'nonce':nonce,'endpoints':endpoints,
            'network':network_settings(e, network_mode), 'defer_verification':defer_verification},root,connections)
        result['network']=network.configure_network()
        result['prepared']=all_ok(hosts,lambda h:rpc(h,'prepare',**requests[h['replica']]),'prepare')
        # Do not retain controller copies of private ceremony keys in any receipt.
        for request in requests.values():request.pop('keys_hex',None)
        keys=None
        result['started']=all_ok(hosts,lambda h:rpc(h,'start'),'start')
        def wait_ready(h):
            try:return rpc(h,'ready')
            except Exception:
                state=rpc(h,'status')
                if 'resource-summary' in state:raise RuntimeError('replica exited before ready')
                return None
        result['ready']=_poll_raptr(hosts,wait_ready,'committee readiness',timeout=240,interval=.2)
        if case=='silent-first-leader':result['pause']=rpc(hosts[1],'pause')
        # Record controller-local RPC bounds even if another arm fails.
        # Host epochs remain in their own clock domains.
        bounds = result['arm_rpc_bounds'] = {h['replica']: {} for h in selected}
        def arm_host(host):
            times = bounds[host['replica']]
            times['controller_send_monotonic_ns'] = time.monotonic_ns()
            try:
                arm = rpc(host, 'arm')
            except BaseException:
                times['controller_error_monotonic_ns'] = time.monotonic_ns()
                raise
            times['controller_receive_monotonic_ns'] = time.monotonic_ns()
            return arm
        result['arm'] = all_ok(selected, arm_host, 'arm')
        if adaptive_drain.enabled('raptr', case, config['drain_ms']/1000):
            result['adaptive_drain'] = adaptive_drain.remote(connections,
                {i: root/'replicas'/f'node-{i}' for i in correct}, config['measurement_duration_ms']/1000+10)
        def completion(h):
            summary=rpc(h,'status').get('resource-summary')
            if summary is not None and (summary.get('status')!='completed' or summary.get('cleanup_confirmed') is not True):
                raise RuntimeError('native sustained completion/cleanup failed')
            return summary
        result['completion']=_poll_raptr(selected,completion,'finite completion',timeout=policy['finalize_s']+100,interval=.5)
        if defer_verification:
            from common_capture import download_job
            if 'adaptive_drain' not in result:
                raise ValueError('post-release capture requires healthy adaptive drain')
            result['warmup_us'] = warmup * 1_000_000
            result['committee_sha256'] = prep.sha(public/'committee.json')
            import native_capture
            jobs = {h['replica']: download_job(h, connections[h['replica']], 'raptr', nonce,
                                               policy['rpc_s']) for h in selected}
            result['transfers'] = native_capture.download_group(output, 'raptr', jobs)
            result['status'] = 'captured'
            return result
        if 'adaptive_drain' in result:
            auth = _verify_raptr_hosts(selected, rpc, result, local_summary=True, warmup_us=warmup*1_000_000)
            finish_raptr(result, auth, config, config_hash, correct, warmup*1_000_000)
            return result
        result['authentication']=_verify_raptr_hosts(selected, rpc, result)
        if case=='silent-first-leader':
            # Reconfirm exact stopped process identity before waking it for cleanup.
            result['pause_at_end']=rpc(hosts[1],'pause')
            result['cleanup'][1]=rpc(hosts[1],'abort')
        if sample is not None:
            result['log_sampling'] = sample
        result['collection'] = _raptr_exports(selected, connections, nonce, output, sample)
        if publication is not None:
            result['publication_evidence'] = _raptr_publications(output, publication, n, nonce)
        replicas=output/'replicas';replicas.mkdir()
        for i in correct:
            collected=output/f'host-{i}'/'files'
            if (collected/'config.json').read_bytes()!=raw.encode():raise ValueError('remote signed configuration differs')
            if json.loads((collected/'verification.json').read_text())!=result['authentication'][i]:raise ValueError('verification reply differs from frozen host evidence')
            shutil.copytree(collected/'replicas'/f'node-{i}',replicas/f'node-{i}')
        before=raptr.bound_files(config,correct,replica_directory=replicas)
        result['reduction']=raptr.normalize(config,correct,output,case,replica_directory=replicas,public_directory=public)
        if config.get('latency_trace') is not None:
            from raptr_latency_decomposition import analyze
            result['latency_decomposition']=analyze(output/'config.json',replicas,correct,
                authentication=result['authentication'])
            reports = [result['authentication'][i]['origin_stages'] for i in correct]
            if reports != result['latency_decomposition']['origin_stages']:
                raise ValueError('Raptr replica stage sums differ from authenticated replay')
            result.update(origin_stages=reports, stage_run_id=config['run_id'])
        if before!=raptr.bound_files(config,correct,replica_directory=replicas):raise ValueError('evidence changed during reduction')
        result['evidence']=before;result['status']='completed'
    except Exception as error:result.update(status='failed',error=f'{type(error).__name__}: {error}')
    finally:
        clean,errors=every(hosts,lambda h:rpc(h,'abort'))
        for i, row in list(clean.items()):
            if not isinstance(row, dict):
                errors[i] = 'missing native cleanup receipt'
                del clean[i]
        result['cleanup'].update(clean)
        if errors or any(not row.get('cleanup_confirmed') for row in clean.values()):
            result.update(status='failed',cleanup_errors=errors or {'confirmation':'owned group cleanup missing'})
        if network:
            try:network.clear_network()
            except Exception as error:result.update(status='failed',network_cleanup_error=str(error))
            result['network']=network.network_evidence
        def unexpected_error(row):
            return (bool(row.get('error')) and not
                    ('arm' in result and row['error'] == 'TimeoutError: finite pilot process deadline expired'))
        if result['status'] == 'failed' and 'prepared' in result:
            failed = {i: row['exit_code'] for i, row in clean.items()
                      if type(row.get('exit_code')) is int and row['exit_code'] != 0
                      and not row.get('aborted') and not row.get('error')}
            if failed:
                result['process_failures'] = failed
            supervisor_errors = [i for i, row in clean.items() if unexpected_error(row)]
            if supervisor_errors:
                result['supervisor_errors'] = sorted(supervisor_errors)
            targets = set(failed) | set(errors) | {r['replica'] for r in result.get('verification_failures', [])}
            targets.update(i for i, row in clean.items() if row.get('status') != 'completed')
            failure_logs.collect(output, result, targets or set(correct),
                fetch=lambda i: rpc(hosts[i], 'failure-logs'), binding=config_hash, raptr=True)
        if (set(clean) == set(range(n)) and not errors
                and all(row.get('cleanup_confirmed') is True and row.get('status') in ('completed', 'failed')
                        and not unexpected_error(row) and failure_logs.stopped(row, nonce) for row in clean.values())):
            if 'arm' in result:
                phase = ('postprocess' if result['status'] in ('completed', 'captured') else
                         'verification' if 'completion' in result else 'workload')
                failure_logs.confirm_cleanup(result, clean, result.get('network'), protocol='raptr', phase=phase)
            elif result.get('process_failures'):
                failure_logs.confirm_cleanup(result, clean, result.get('network'))
        if persist_result:
            import trial_storage
            trial_storage.write_result(output/'result.json', result)
    return result



def finish_raptr(result, auth, config, config_hash, correct, warmup_us):
    import replica_evidence
    result['authentication'] = auth
    local = [auth[i].pop('local_summary') for i in correct]
    if any(auth[i].get('verified') is not True or s['config_sha256'] != config_hash or auth[i]['signer'] != i
           or s['report']['binding'] != auth[i]['receipt_sha256'] for i,s in enumerate(local)):
        raise ValueError('Raptr local verification binding differs')
    stages = [auth[i]['origin_stages'] for i in correct] if config.get('latency_trace') else None
    cohort = replica_evidence.finish(result, [s['report'] for s in local], 'raptr', config['run_id'],
        config['finite_workload']['counts'], config['measurement_duration_ms']*1000,
        config['finite_workload']['useful_bytes'], stages, warmup_us=warmup_us)
    totals = {k:sum(s['counts'][k] for s in local) for k in
              ('planned','offered','admitted','rejected','cancelled','completed','unfinished','unoffered')}
    _require_raptr_progress(result, correct, local)
    result['reduction'] = dict(cohort=cohort, populations=totals,
        per_origin={str(i):s['counts'] for i,s in enumerate(local)},
        traffic={str(i):s['traffic'] for i,s in enumerate(local)})
    result['status'] = 'completed'
