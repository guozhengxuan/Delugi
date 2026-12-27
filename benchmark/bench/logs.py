"""Narwhal-style log summaries over verified, identity-based campaign evidence.

The remote runners collect complete journals and optionally sample process logs.
This parser reads those retained results, checks their frozen hashes and uses
origin-local latency endpoints. It never substitutes missing latency with zero.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import tarfile
from .config import read
import campaign_execute
import compact_campaign
import load_refinement
import sweep_results


class ParseError(ValueError):
    pass


class LogParser:
    def __init__(self, directory):
        self.directory=Path(directory).resolve()
        self.state=read(self.directory/'state.json')
        self.plan=read(self.directory/'plan.json')
        if self.state['identity']['plan_sha256']!=self.plan['plan_sha256']:
            raise ParseError('logs and campaign plan differ')
        try:
            self.bandwidth_checks = campaign_execute.bandwidth_evidence(self.plan,self.state,self.directory)
        except (ValueError, KeyError, TypeError) as error:
            raise ParseError(f'invalid bandwidth evidence: {error}') from error
        sweep = self.state.get('sweep_schema') == 1
        if sweep and compact_campaign.digest({k: v for k, v in self.plan.items()
                                              if k != 'plan_sha256'}) != self.plan['plan_sha256']:
            raise ParseError('saved sweep plan changed')
        try:
            cells = load_refinement.trials(self.plan, self.state) if sweep else self.plan['trials']
        except (ValueError, KeyError, TypeError) as error:
            raise ParseError(f'invalid sweep decision: {error}') from error
        expected = {cell['id']: cell for cell in cells}
        ids = [r['trial_id'] for r in self.state['rows']]
        if len(ids) != len(set(ids)) or not set(ids) <= expected.keys():
            raise ParseError('duplicate or unplanned trial in logs')
        if self.state['status'].startswith('completed') and set(ids) != expected.keys():
            raise ParseError('completed campaign has missing trials')
        if 'schedule' in self.plan['config'] and ids != list(expected)[:len(ids)]:
            raise ParseError('trial order differs from schedule')
        self.rows = []
        self.stages = {}
        self.network_modes = set()
        for record in self.state['rows']:
            cell = expected[record['trial_id']]
            target = campaign_execute.trial_row(cell, self.plan) if sweep else cell
            for field in ('protocol', 'nodes', 'case', 'repeat', 'phase'):
                if field in target and (sweep or field in record) and target[field] != record.get(field):
                    raise ParseError(f'trial {field} differs from plan')
            rate = cell.get('total_honest_input_tps')
            if rate is not None and rate != record.get('rate'):
                raise ParseError('trial input rate differs from plan')
            row = {k: record.get(k) for k in ('trial_id', 'protocol', 'nodes', 'case', 'rate', 'status', 'error')}
            if sweep:
                for field in ('warmup_s', 'host_vcpus', 'profile_sha256', 'qs_poll_ms', 'dissemination', 'heavy_trace'):
                    if ((field in target) != (field in record)
                            or type(record.get(field)) is not type(target.get(field))
                            or record.get(field) != target.get(field)):
                        raise ParseError(f'trial {field} differs from plan')
                    if field in target:
                        row[field] = target[field]
                if row.get('host_vcpus') == 8 and (row['status'] in sweep_results.SUCCESS
                                                    or 'build_binding_sha256' in record):
                    try:
                        digest = sweep_results.build_digest(self.state, row['protocol'])
                    except (AttributeError, KeyError, TypeError, ValueError) as error:
                        raise ParseError(f'invalid retained build bindings: {error}') from error
                    if record.get('build_binding_sha256') != digest:
                        raise ParseError('trial build binding differs from campaign')
                    row['build_binding_sha256'] = digest
            if record.get('trial_vcpus') != target.get('trial_vcpus'):
                raise ParseError('trial CPU allocation differs from plan')
            if 'trial_vcpus' in target:
                row['trial_vcpus'] = target['trial_vcpus']
            if record.get('tcp_window') != target.get('tcp_window'):
                raise ParseError('trial TCP setting differs from plan')
            if 'tcp_window' in target:
                row['tcp_window'] = target['tcp_window']
            if 'meter' in record:
                row['meter'] = record['meter']
            row['repeat'] = record.get('repeat', cell.get('repeat'))
            row['phase'] = record.get('phase', 'coarse' if row['case'] == 'healthy' else 'fault')
            resolved_path = self.directory / 'resolved' / (record['trial_id'] + '.json')
            resolved = read(resolved_path) if resolved_path.is_file() else {}
            effective = resolved.get('effective', {})
            duration = self.plan['config']['duration']['measure_s']
            row['duration_s'] = effective.get('duration', {}).get('measure_s', duration)
            if sweep and (row['duration_s'] != duration or record.get('duration_s') != duration):
                raise ParseError('trial duration differs from plan')
            if sweep and effective.get('total_honest_input_tps', row['rate']) != row['rate']:
                raise ParseError('trial input rate differs from resolved controls')
            row['useful_transaction_bytes'] = self.plan['config']['useful_transaction_bytes']
            row['faults'] = 0 if row['case'] == 'healthy' else len(effective.get('faulty_identities', [0]))
            binding = record.get('result')
            if binding:
                path = self.directory / 'trials' / row['trial_id'] / 'result.json'
                if not path.is_file() or path.is_symlink():
                    raise ParseError('result file absent or linked')
                digest = binding['sha256']
                try:
                    result = campaign_execute.read_trial_result(path, digest)
                except campaign_execute.TCPBindingError as error:
                    raise ParseError('TCP window evidence missing or changed') from error
                except (OSError, ValueError) as error:
                    raise ParseError('frozen trial result changed') from error
                if sweep and result.get('status') != row['status']:
                    raise ParseError('trial status differs from retained result')
                if sweep and 'local_manifest_sha256' in result and result['protocol'] != row['protocol']:
                    raise ParseError('trial protocol differs from retained result')
                network = result.get('network') or result.get('network_shaping') or {}
                uniform = self.state.get('source') == 'uniform-loopback-v1'
                local = uniform or 'local_manifest_sha256' in result or self.state.get('source') == 'unshaped-loopback-v1'
                mode = 'loopback' if local else network.get('settings', {}).get('mode', 'controlled')
                if uniform:
                    mode = 'uniform-loopback'
                    controls = self.plan['config']['network']
                    if (any(effective.get('network', {}).get(k) != v for k, v in controls.items())
                            or effective.get('timing', {}).get('Delta_ms') != self.plan['config']['timing']['Delta_ms']):
                        raise ParseError('uniform network controls or delay bound differ from plan')
                    proxy = result.get('uniform_proxy', {})
                    report = path.parent/'trial/proxy.json'
                    if (report.is_symlink() or not report.is_file()
                            or hashlib.sha256(report.read_bytes()).hexdigest() != proxy.get('report_sha256')):
                        raise ParseError('uniform proxy evidence absent or changed')
                    from uniform_replay import matrix, validate
                    active = sorted(set(range(row['nodes'])) - set(effective['faulty_identities']))
                    try:
                        measured = validate(read(report), active)
                        if (measured['delay_matrix_ms'] != matrix(row['nodes'], controls['added_one_way_delay_ms'])
                                or measured['source_egress_mbps'] != controls['validator_egress_mbps']
                                or any(proxy.get(k) != v for k, v in measured.items())):
                            raise ValueError('inconsistent link measurements')
                    except (KeyError, TypeError, ValueError) as error:
                        raise ParseError(f'invalid uniform proxy evidence: {error}') from error
                topology = effective.get('network', {}).get('topology', mode)
                if local and topology != mode:
                    raise ParseError('local run has inconsistent network topology')
                self.network_modes.add(topology)
                # Reproduce the historical cache schema before adding new columns.
                try:
                    isolated = result.get('status') == 'failed' and self.state['status'] == 'completed_with_failures'
                    if sweep and (isolated or result.get('status') in sweep_results.SUCCESS):
                        if isolated and not campaign_execute.isolated_replica_failure(
                                result, row['nodes'], protocol=row['protocol'], case=row['case']):
                            raise ValueError('missing confirmed isolation of replica failure')
                        campaign_execute.check_trial_environment(self.plan, self.state, result, row)
                        if 'trial_vcpus' in row:
                            campaign_execute.check_cpu_controls(self.plan, row, read(resolved_path))
                        controls = compact_campaign.trial_config(self.plan['config'], cell)
                        if (effective.get('duration', {}).get('warmup_s', 0) != row.get('warmup_s', 0)
                                or (not isolated and result.get('warmup_us', 0) != row.get('warmup_s', 0) * 1_000_000)):
                            raise ValueError('resolved or retained warmup differs from plan')
                        if row.get('host_vcpus') == 8:
                            if compact_campaign.digest(resolved.get('requested')) != compact_campaign.digest(controls):
                                raise ValueError('resolved profile differs from plan')
                            native = effective.get('node_options', {})
                            if ('qs_poll_ms' in row and native.get('quorum_store', {}).get(
                                    'batch_generation_poll_interval_ms', 150) != row['qs_poll_ms']):
                                raise ValueError('resolved Raptr polling interval differs from plan')
                            if 'dissemination' in row and effective.get('dissemination', 'local') != row['dissemination']:
                                raise ValueError('resolved Moonshot dissemination differs from plan')
                            if bool(effective.get('causal_trace') or native.get('latency_trace')) != row['heavy_trace']:
                                raise ValueError('resolved trace policy differs from plan')
                        if effective.get('tcp_window') != controls.get('tcp_window'):
                            raise ValueError('resolved TCP setting differs from plan')
                        if not isolated:
                            options = self.plan['config'].get('protocol_options', {}).get(row['protocol'], {})
                            sweep_results.check_controls(result, row, options, recorded_mode=effective.get('signature_mode'))
                    enriched = sweep_results.metrics(result, row)
                    if result.get('status') in sweep_results.SUCCESS and 'origin_stages' in result:
                        from stage_summary import trial_summary
                        self.stages[row['trial_id']] = trial_summary(result, row['protocol'], row['nodes'], effective)
                    cached = enriched if sweep else campaign_execute.metrics(result, row['protocol'])
                except (KeyError, TypeError, ValueError) as error:
                    raise ParseError(f'invalid retained metrics: {error}') from error
                if cached != record.get('metrics'):
                    raise ParseError('summary metrics differ from retained trial evidence')
                row.update(enriched or {})
                row.update(cached or {})
                if enriched:
                    row['cohort_status'] = 'all_completed' if not enriched['unfinished'] else 'unfinished_requests'
                    row['cohort_completion_fraction'] = enriched['completion_fraction']
                row['result_sha256'] = digest
            elif row['status'] in sweep_results.SUCCESS:
                raise ParseError('successful trial is missing its bound result')
            self.rows.append(row)

    @classmethod
    def process(cls,directory):return cls(directory)

    def result(self):
        lines = ['Protocol  n  Case  Repeat  Status  Offered / admitted / output (tx/s)  '
                 'p50 latency in ms (admission / scheduled)  Completed / scheduled']
        def number(v):
            return 'n/a' if v is None else f'{v:.2f}'

        def latency(row, endpoint):
            key = endpoint + '_p50'
            bound = row.get(key + '_lower_bound_ms')
            if row.get(key + '_status') == 'censored' and bound is not None:
                return '>=' + number(bound)
            return number(row.get(key + '_ms'))

        for r in self.rows:
            label = r['protocol']
            if mode := sweep_results.treatment_label(r):
                label += f" ({mode})"
            if r['protocol'] == 'delugi' and r.get('proposal_compression', 'off') != 'off':
                label += f" ({r['proposal_compression']}, experimental)"
            if r['protocol'] == 'delugi' and r.get('compact_vote'):
                label += " (compact VOTE, experimental)"
            if r.get('signature_mode'):
                label += f" ({r['signature_mode']})"
            if r.get('threshold_lanes_only'):
                label += " (mempool only)"
            if 'dissemination' in r:
                label += f" ({r['dissemination']})"
            if 'qs_poll_ms' in r:
                label += f" (QS {r['qs_poll_ms']} ms)"
            if r.get('heavy_trace'):
                label += " (traced)"
            if r['protocol'].startswith('autobahn') and r.get('use_fast_path') is False:
                label += " (fast path off)"
            output_rate = r.get('window_all_origin_tps') if r.get('warmup_s') else r.get('goodput_tps')
            lines.append(f"{label}  {r['nodes']}  {r['case']}  {r.get('repeat')}  {r['status']}  "
                         f"{r['rate']} / {number(r.get('admission_tps'))} / {number(output_rate)}  "
                         f"{latency(r, 'admission')} / {latency(r, 'end_to_end')}  "
                         f"{r.get('completed', '?')} / {r.get('scheduled', '?')}")
            if r.get('cohort_status') == 'unfinished_requests':
                lines.append(f"INCOMPLETE  {r['scheduled'] - r['completed']} unfinished at collection, "
                             f"{r.get('unadmitted')} unadmitted and {r.get('admitted_unfinished')} admitted unfinished.")
        lines += ['Output rate counts unique verified own-origin completions inside the measurement window, including carry-in from warmup.',
                  'Latency and completion counts cover requests scheduled during measurement.',
                  'Latency and cohort completion include drain. Censored latencies show a lower bound when available.']
        return '\n'.join(lines)

    def export(self, output=None):
        output=Path(output or self.directory/'logs');output.mkdir(parents=True,exist_ok=True)
        (output/'summary.txt').write_text(self.result()+'\n')
        data={'schema':1,'plan_sha256':self.plan['plan_sha256'],'status':self.state['status'],
              'identity':self.state['identity'],
              'rows':self.rows,'source':'hash-checked trial results',
              'comparison_eligible':self.state.get('comparison_eligible',False),
              'measurement_duration_s':self.plan['config']['duration']['measure_s'],
              'drain_s':self.plan['config']['duration']['drain_s'],
              'parameters':{'nodes':sorted({r['nodes'] for r in self.rows}),
                  'tx_bytes':self.plan['config']['useful_transaction_bytes'],
                  'Delta_ms':self.plan['config'].get('timing',{}).get('Delta_ms'),
                  'egress_mbps':self.plan['config'].get('network',{}).get('validator_egress_mbps'),
                  'added_delay_ms':self.plan['config'].get('network',{}).get('added_one_way_delay_ms'),
                  'network_modes':sorted(self.network_modes)}}
        data['refinements'] = self.state.get('refinements', {})
        if 'refinement_admissions' in self.state:
            data['refinement_admissions'] = self.state['refinement_admissions']
        if self.bandwidth_checks:
            data['bandwidth_checks'] = self.bandwidth_checks
        if self.network_modes == {'loopback'}:
            data['parameters'].update(egress_mbps=None, added_delay_ms=0)
        reports = sweep_results.export_reports(data, output, plan=self.plan)
        if any('trial_vcpus' in r for r in self.rows):
            from . import bls_report
            reports.update(bls_report.export(self.rows, self.stages, output))
        return {'directory': str(output), 'text': self.result(), **reports}

    def download(self, destination=None):
        """Bundle already-downloaded logs; no extra workload or remote execution."""
        destination=Path(destination or self.directory/'downloaded-logs.tar.gz').resolve()
        if destination.exists():raise ParseError('choose a new log archive destination')
        ignored={'artifact','shared-build','snapshot','specification','keys','private-keys',
                 'native-keys','private-tls','.plot-cache'}
        allowed={'.json','.jsonl','.log','.stdout','.stderr','.txt','.csv','.sqlite','.db'}
        selected=[];total=0
        for path in sorted(self.directory.rglob('*')):
            if path.is_symlink():continue
            if not path.is_file() or path.suffix not in allowed or ignored.intersection(path.relative_to(self.directory).parts):continue
            if path.name.startswith(('key-','secret-')) or path.name=='private.key':continue
            total+=path.stat().st_size
            if total>2*1024**3:raise ParseError('log archive exceeds 2GiB; raw files remain retained')
            selected.append(path)
        destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        temporary=destination.with_name(destination.name+'.pending')
        try:
            with temporary.open('xb') as stream:
                temporary.chmod(0o600)
                with tarfile.open(fileobj=stream,mode='w:gz') as archive:
                    for path in selected:archive.add(path,arcname=path.relative_to(self.directory),recursive=False)
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
        with destination.open('rb') as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
        return {'archive':str(destination),'sha256':digest,'files':len(selected),'uncompressed_bytes':total,
                'scope':'downloaded per-replica logs/results; build snapshots and private key directories excluded'}
