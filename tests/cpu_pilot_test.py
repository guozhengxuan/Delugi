"""Offline CPU plans, role histograms, resource receipts and replay checks."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import campaign_adapters
import campaign_execute as execute
import compact_campaign as campaign
import cpu_pilot
from bench.config import parameters
from plan_cpu_pilot import profile
import role_summary
import sweep_results


def base():
    path = ROOT/'benchmark/parameters.monitored-n31-8vcpu.example.json'
    if not path.exists():
        path = ROOT/'benchmark/parameters.monitored-n31.example.json'
    return json.loads(path.read_bytes())


class CpuPilot(unittest.TestCase):
    def setUp(self):
        self.params = profile(base(), 4)
        self.cfg = parameters(self.params)
        spec = {'wire_profile': campaign.spec_provenance.RECOVERY_WIRE_PROFILE, 'files': []}
        with patch.object(campaign.spec_provenance, 'validate_spec', return_value=(None,b'fixture',spec,None,[])):
            self.plan = campaign.create_plan(self.cfg)
        self.arms = campaign_adapters.resolve_plan(self.plan)
        self.rows = [execute.trial_row(c, self.plan) for c in self.plan['trials']]
        self.inventory = dict(hosts=[dict(replica=i, budget=dict(cpus=list(range(8)), memory_bytes=32*2**30,
                                                                 enforcement='dedicated_host')) for i in range(31)])

    def test_schedule_and_binding(self):
        self.assertEqual([r['trial_vcpus'] for r in self.rows], [4,8,8,4,4,8,8,4])
        self.assertEqual(len({r['trial_id'] for r in self.rows}), 8)
        for row, arm in zip(self.rows,self.arms):
            self.assertEqual(arm['effective']['affinity']['trial_id'], row['trial_id'])
            self.assertEqual(arm['effective']['affinity']['trial_vcpus'], row['trial_vcpus'])
            resolved = {k:v for k,v in arm.items() if k != 'trial_id'}
            execute.check_cpu_controls(self.plan, row, resolved)
            with self.assertRaises(ValueError):
                execute.check_cpu_controls(self.plan, row, dict(resolved, effective={}))
        self.assertEqual(len(profile(base())['bench']['schedule']),4)

    def test_reject_partial_mixed_duplicate_or_unbound_trials(self):
        for key, val in [('trial_vcpus',4), ('trial_vcpus',8.0), ('trial_vcpus',True),
                         ('trial_vcpus',6), ('rate',50000), ('protocol','autobahn'),
                         ('tcp_window',dict(retain_after_idle=True, sample_ms=100))]:
            params=copy.deepcopy(self.params)
            params['bench']['schedule'][1][key]=val
            with self.assertRaises(ValueError):
                parameters(params)
        for mutate in (lambda p:p['bench']['schedule'].pop(),
                       lambda p:p['bench']['schedule'][0].pop('trial_vcpus'),
                       lambda p:p['node'].pop('host_vcpus'),
                       lambda p:p['node']['protocol_options']['simpleit-mempool'].update(threshold_lanes_only=False),
                       lambda p:p['node']['protocol_options']['raptr'].pop('latency_trace')):
            params=copy.deepcopy(self.params)
            mutate(params)
            with self.assertRaises(ValueError):
                parameters(params)
        changed=dict(self.plan['trials'][0],trial_vcpus=8)
        with self.assertRaises(ValueError):
            campaign.trial_config(self.cfg,changed)

    def test_reused_publications_and_rpc(self):
        original=copy.deepcopy(self.inventory)
        for arm in self.arms:
            published = self.inventory if arm['protocol']=='raptr' else dict(inventory=self.inventory)
            selected=cpu_pilot.placement(arm,published)
            hosts=selected.get('inventory',selected)['hosts']
            self.assertEqual([h['budget']['affinity']['replica'] for h in hosts],list(range(31)))
            self.assertEqual(self.inventory,original)
        tamper=copy.deepcopy(self.arms[0])
        tamper['effective']['affinity']['trial_vcpus']=8
        with self.assertRaises(ValueError):
            cpu_pilot.placement(tamper,self.inventory)
        self.inventory['hosts'][0]['budget']['cpus']=[0,1,2,3]
        with self.assertRaises(ValueError):
            cpu_pilot.placement(self.arms[0],self.inventory)

    def test_receipts_and_grouping(self):
        series=[]
        for arm,row in zip(self.arms[:4],self.rows):
            mask=[0,1,4,5] if row['trial_vcpus']==4 else list(range(8))
            data=cpu_pilot.placement(arm,self.inventory)
            samples={}
            for host in data['hosts']:
                audit=dict(policy=host['budget']['affinity'], sibling_pairs=[[0,4],[1,5],[2,6],[3,7]],
                           mask=mask,samples=70,tasks_checked=700,max_threads=10,max_processes=2)
                samples[str(host['replica'])]=dict(nonce='trial', exit_code=0,
                    owned_group_cleanup=dict(group_empty=True), child_peak_rss_bytes=100,
                    child_user_seconds=50.,child_system_seconds=2.,
                    effective_budget=dict(affinity=audit,cpus=mask,cpu_enforcement='inherited_process_affinity'))
            key='completion' if arm['protocol']=='raptr' else 'cpu_resources'
            result=dict(nonce='trial',status='completed',**{key:samples})
            cpu_pilot.check(self.plan,row,result)
            self.assertEqual(cpu_pilot.metrics(result)['supervised_cpu_seconds'],1612.)
            series.append(dict(row,status='not_run'))
            for field, val in [('samples',0), ('mask',[0]), ('policy',{}), ('sibling_pairs',[[0,1]]*4)]:
                before=samples['0']['effective_budget']['affinity']
                with patch.dict(before,{field:val}),self.assertRaises(ValueError):
                    cpu_pilot.check(self.plan,row,result)
            samples.pop('30')
            with self.assertRaises(ValueError):
                cpu_pilot.check(self.plan,row,result)
        grouped = sweep_results.grouped(series)
        self.assertEqual(len(grouped),4)
        import campaign_plot
        labels = [campaign_plot._profile(sweep_results.series_key(r))[0] for r in grouped]
        self.assertEqual(len(set(labels)), 4)
        self.assertTrue(all('vCPU' in label for label in labels))

    def test_native_summary_requires_nonce_and_clean_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'supervisor.log'
            record=dict(event='deployment_resource_summary',nonce='one',exit_code=0,
                        owned_group_cleanup=dict(group_empty=True))
            line=json.dumps(record)+'\n'
            path.write_text('setup\n'+line)
            self.assertEqual(cpu_pilot.supervisor(path,'one'),record)
            with self.assertRaises(ValueError):
                cpu_pilot.supervisor(path,'other')
            for contents in (line+line, '', json.dumps(dict(record,exit_code=1))):
                path.write_text(contents)
                with self.assertRaises(ValueError):
                    cpu_pilot.supervisor(path,'one')

    def test_operation_histograms_and_rejections(self):
        for protocol, labels in [('raptr', ['qs_bls_sign','qs_ack_deferred','consensus_bls_verify_aggregate',
                                             'consensus_bls_verify_share_rejected','qs_dispatch_queue']),
                                 ('simpleit-mempool',['availability_sign','prepare_verify_share',
                                                      'prepare_combine','prepare_verify_certificate_rejected'])]:
            ops={k:role_summary.encode([1000,2000]) for k in labels}
            stats=role_summary.aggregate(protocol,[dict(replica=i,role_timing=ops) for i in range(2)])
            self.assertTrue(all(r['count']==4 for r in stats['operations'].values()))
            alternate='raptr' if protocol!='raptr' else 'simpleit-mempool'
            with self.assertRaises(ValueError):
                role_summary.aggregate(alternate,[dict(replica=0,role_timing=ops)])
