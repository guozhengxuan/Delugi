"""Offline failure and admission checks. All remote interfaces are simulated."""
from contextlib import ExitStack
import csv
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'scripts'), str(ROOT/'benchmark')]
import aliyun_eight_execution_test as fixture
from bench import monitored
import campaign_execute as engine
import common_cloud_worker as worker
import cpu_pilot
import failure_logs
from plan_cpu_pilot import profile
import trial_storage


class Admission(unittest.TestCase):
    def test_reject_carry_in_empty_measurement_nan_and_growth(self):
        observations = [dict(pending_admitted=0) for _ in range(11)]
        metrics = dict(admission_fraction=1., completion_fraction=1., goodput_tps=100,
                       measurement_completion_count=3000, stability=dict(samples=observations))
        row = dict(status='completed', rate=100, duration_s=30, metrics=metrics)
        self.assertTrue(engine.accepted(row))
        for bad in [dict(admission_fraction=.0094, completion_fraction=0, carry_in_completion_count=35767),
                    dict(measurement_completion_count=0, carry_in_completion_count=3000),
                    dict(completion_fraction=.989), dict(admission_fraction=.989),
                    dict(completion_fraction=float('nan')), dict(stability=None)]:
            self.assertFalse(engine.accepted(dict(row, metrics=dict(metrics, **bad))))
        observations[-1]['pending_admitted'] = 15
        self.assertTrue(engine.accepted(row))
        observations[-1]['pending_admitted'] = 16
        self.assertFalse(engine.accepted(row))

    def test_arm_lead_and_lost_reply(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        worker.write(root/'request.json', dict(protocol='raptr', configuration_sha256='a'*64))
        worker.write(root/'config.json', dict(run_id='a'*64))
        with patch.object(worker, 'root_for', return_value=root), patch.object(worker, 'ready'), \
             patch.object(worker, 'clock_us', side_effect=[11]):
            arm = worker.arm(dict(nonce='a'*32))
            self.assertEqual(arm['epoch_us'], 2500011)
            self.assertEqual(worker.arm(dict(nonce='a'*32)), arm)


class SweepStop(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.root/'runs/sweep'
        self.directory.mkdir(parents=True)
        self.plan = dict(config=dict(committees=[31], duration=dict(measure_s=30)), trials=[
            dict(id=str(i), nodes=31, case='healthy', protocol=p, total_honest_input_tps=75000, repeat=0)
            for i,p in enumerate(('delugi','raptr','autobahn','commit-moonshot'))])
        self.rows = [engine.trial_row(t, self.plan) for t in self.plan['trials']]
        self.state = dict(status='running', active_trial=self.rows[1],
                          rows=[dict(self.rows[0], status='completed')])
        engine.aliyun_bench.save(self.directory/'plan.json', self.plan)

    def run_stop(self):
        path = self.directory/'state.json'
        engine.aliyun_bench.save(path, self.state)
        monitored.finalize_interrupted(self.root)
        result = engine.read(path)
        self.assertEqual(result['status'], 'interrupted')
        self.assertIsNone(result['active_trial'])
        with (self.directory/'results.csv').open() as src:
            rows = list(csv.DictReader(src))
        self.assertEqual([r['status'] for r in rows], [r['status'] for r in result['rows']])
        self.assertEqual([r['trial_id'] for r in rows], list('0123'))
        monitored.finalize_interrupted(self.root)
        self.assertEqual(engine.read(path), result)
        return [r['status'] for r in rows]

    def test_interrupted_after_kill_and_between_cells(self):
        self.assertEqual(self.run_stop(), ['completed','interrupted','not_run','not_run'])
        self.state['active_trial'] = None
        self.assertEqual(self.run_stop(), ['completed','not_run','not_run','not_run'])

    def test_terminal_rows_preserved_on_worker_exit(self):
        self.state.update(status='failed')
        self.state['rows'].append(dict(self.rows[1], status='failed'))
        self.assertEqual(self.run_stop(), ['completed','failed','not_run','not_run'])


class DiskPressure(unittest.TestCase):
    """Real subprocess lifecycle with Linux-specific CPU checks stubbed on macOS."""
    def exercise(self, action):
        with tempfile.TemporaryDirectory() as work, ExitStack() as tests:
            root = Path(work)
            binary = root/'node'
            binary.write_text('#!' + sys.executable + '\n' + '''import errno, os, time
from pathlib import Path
directory = Path("replicas/node-3")
directory.mkdir(parents=True)
(directory/"final.json").write_bytes(b'{"partial":')
''' + action)
            binary.chmod(0o700)
            config = root/'config.json'
            worker.write(config, dict(run_id='f'*64))
            nonce = 'f'*32
            request = dict(nonce=nonce, protocol='raptr', replica=3, timeout_seconds=5,
                           disk_bytes=16*1024, artifact=str(root), binary_sha256=worker.digest(binary),
                           configuration_sha256=worker.digest(config),
                           budget=dict(cpus=[0], enforcement='dedicated_host'))
            worker.write(root/'request.json', request)
            tests.enter_context(patch.object(worker, 'root_for', return_value=root))
            tests.enter_context(patch.object(os, 'sched_getaffinity', return_value={0}, create=True))
            tests.enter_context(patch.object(os, 'sysconf', return_value=4096))
            for func, value in [('validate_resource_budget',{}), ('host_swap_bytes',0),
                                ('apply_affinity',None), ('pid_start',1)]:
                tests.enter_context(patch.object(worker.resources, func, return_value=value))
            self.assertEqual(worker.supervise(nonce), 1)
            summary = worker.read(root/'resource-summary.json')
            self.assertEqual(summary['status'], 'failed')
            self.assertIn('owned_group_cleanup', summary, summary)
            self.assertIs(summary['owned_group_cleanup']['group_empty'], True)
            self.assertIs(summary['cleanup_confirmed'], True)
            self.assertTrue((root/'replicas/node-3/final.json').exists())
            with self.assertRaisesRegex(ValueError, 'completed owned cleanup'):
                worker.rpc(dict(nonce=nonce, action='verify'))
            self.assertFalse((root/'verification.json').exists())
            return summary, (root/'node.stderr').read_text()

    def test_disk_cap_while_alive_reaps_owned_process(self):
        receipt, _ = self.exercise('Path("bulk").write_bytes(bytes(65536))\ntime.sleep(10)\n')
        self.assertIn('sampled disk envelope', receipt['error'])
        self.assertIn('SIGTERM', receipt['owned_group_cleanup']['signals'])

    def test_final_poll_checks_journal_growth(self):
        receipt, _ = self.exercise('Path("bulk").write_bytes(bytes(65536))\n')
        self.assertIn('sampled disk envelope', receipt['error'])

    def test_injected_enospc_at_journal_freeze(self):
        receipt, error = self.exercise('raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))\n')
        self.assertIn(f'Errno {errno.ENOSPC}', error)
        self.assertNotEqual(receipt['exit_code'], 0)

    def test_disk_full_during_controller_commit_does_not_publish_partial_result(self):
        with tempfile.TemporaryDirectory() as folder, patch.multiple(trial_storage, FILE_BYTES=4096, PART_BYTES=2048):
            location = Path(folder)/'result.json'
            with patch.object(os, 'link', side_effect=OSError(errno.ENOSPC, 'disk full')), self.assertRaises(OSError):
                trial_storage.write_result(location, dict(receipt='x'*10000))
            self.assertFalse(location.exists())


class IsolatedCPU(unittest.TestCase):
    def setUp(self):
        self.f = fixture.EightTrials()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        params = profile(json.loads((ROOT/'benchmark/parameters.monitored-n31-8vcpu.example.json').read_bytes()), 1)
        self.f.plan = fixture.run_sweep.plan_for(params)
        self.f.bindings = dict(common=dict(archive=dict(sha256="d"*64)))

    def trial(self, arm, *, native=False):
        plan = self.f.plan
        cell = plan['trials'][arm]
        row = engine.trial_row(cell, plan)
        cpus = cell['trial_vcpus']
        mask = [0,1,4,5] if cpus==4 else list(range(8))
        settings = cpu_pilot.policy(plan['config'], cell)
        network = dict(backend='observed-provider-wan-v1', synthetic_network_changes=False,
                       cleanup=dict(synthetic_network_changes=False))
        result = fixture.synthetic_result('raptr', 20000)
        result.update(nonce='c'*32, network=network, warmup_us=15_000_000)
        result['cohort'].update(warmup=dict(duration_us=15_000_000), measurement_us=30_000_000)
        records = {}
        for i in range(31):
            short = i == 3 and arm==0
            audit = dict(policy=dict(settings, replica=i), mask=mask, sibling_pairs=[[0,4],[1,5],[2,6],[3,7]],
                         samples=1 if short else 70, tasks_checked=200, max_processes=1, max_threads=2)
            records[i] = dict(event='deployment_resource_summary', nonce=result['nonce'], exit_code=int(short),
                              owned_group_cleanup=dict(group_empty=True), child_user_seconds=2.,
                              child_system_seconds=1., child_peak_rss_bytes=512, cleanup_confirmed=True,
                              effective_budget=dict(cpus=mask, affinity=audit, cpu_enforcement='inherited_process_affinity'))
        if arm==1:
            result['completion'] = records
        else:
            result.update(status='failed', process_failures={3:1}, cleanup=records)
            if native:
                # Native controllers read the per-host summaries from the authenticated RPC log.
                output = Path(self.enterContext(tempfile.TemporaryDirectory()))
                for i,record in records.items():
                    (output/f'supervisor-{i}.log').write_text(json.dumps(record)+'\n')
                cpu_pilot.collect(output, result, records, {3:'nonzero'})
                result['supervisor_failures'] = {3:1}
                result['cleanup'] = {i:dict(state='finished', exit_code=r['exit_code']) for i,r in records.items()}
                row['protocol'] = 'simpleit-mempool'
            failure_logs.confirm_cleanup(result, records, network, protocol=row['protocol'], phase='workload')
        return row, result

    def test_crash_then_remaining_cpu_trial_runs_and_replays(self):
        rows = [self.trial(i)[1] for i in range(2)]
        self.f.failure = {1:rows[0], 2:rows[1]}
        # Supply a mock dedicated host inventory to the real affinity selector.
        original = cpu_pilot.placement
        def inventory(resolved, _):
            selected = original(resolved, dict(hosts=[dict(replica=i, budget=dict(cpus=list(range(8)),
                        memory_bytes=32*2**30, enforcement='dedicated_host')) for i in range(31)]))
            return dict(hosts=[h['replica'] for h in selected['hosts']])
        with patch.object(cpu_pilot, 'placement', side_effect=inventory):
            state = self.f.execute()
            self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
            self.assertEqual([(r['trial_vcpus'], r['status']) for r in state['rows']],
                             [(4,'failed'), (8,'completed')])
            self.assertIsNone(state['rows'][0]['metrics'])
            self.assertEqual(len(self.f.calls), 2)
            self.assertEqual(self.f.execute()['status'], 'completed_with_failures')
            self.assertEqual(len(self.f.calls), 2)

    def test_failed_native_observations_remain_bound(self):
        row, result = self.trial(0, native=True)
        cpu_pilot.check(self.f.plan, row, result)
        self.assertEqual(result['cpu_resources'][3]['exit_code'], 1)
        altered = result['cpu_resources'][3]
        for key,val in [('nonce','err'), ('exit_code',0), ('owned_group_cleanup',{'group_empty':False})]:
            with patch.dict(altered, {key:val}), self.assertRaises(ValueError):
                cpu_pilot.check(self.f.plan, row, result)
        result['cpu_missing_replicas'] = [3]
        result['cpu_resources'].pop(3)
        cpu_pilot.check(self.f.plan, row, result)
        result['cpu_resources'].pop(4)
        result['cpu_missing_replicas'].append(4)
        with self.assertRaises(ValueError):
            cpu_pilot.check(self.f.plan, row, result)


if __name__=='__main__':
    unittest.main()
