from pathlib import Path
import hashlib
import json
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'benchmark'))
from bench.logs import LogParser,ParseError
from bench.plot import render
from bench import build
import campaign_execute
import compact_campaign
import sweep_results


class FabricLogs(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.plan={'plan_sha256':'a'*64,'config':{'duration':{'measure_s':60,'drain_s':15},'useful_transaction_bytes':1},'trials':[{'id':'one'},{'id':'two'}]}
        q={'value_ms':None,'lower_bound_ms':500,'status':'censored'}
        result={'cohort':{'endpoint_contract':'local clock','scheduled_to_output':dict.fromkeys(('p50','p95','p99'),q),
                'admission_to_output':dict.fromkeys(('p50','p95','p99'),q),'window':{'completion_count':30},'scheduled':100,'completed':30}}
        self.metrics={'scheduled':100,'completed':30,'goodput_tps':.5}
        p=self.root/'trials/one/result.json';p.parent.mkdir(parents=True);p.write_text(json.dumps(result))
        self.state={'identity':{'plan_sha256':'a'*64},'status':'completed','rows':[
            {'trial_id':'one','protocol':'delugi','nodes':4,'case':'healthy','rate':100,'status':'completed','result':{'sha256':hashlib.sha256(p.read_bytes()).hexdigest()},'metrics':self.metrics},
            {'trial_id':'two','protocol':'raptr','nodes':4,'case':'silent-first-leader','rate':100,'status':'failed','error':'retained failure'}]}
        self.save()
        self.mock=patch('campaign_execute.metrics',return_value=self.metrics);self.mock.start();self.addCleanup(self.mock.stop)

    def save(self):
        (self.root/'state.json').write_text(json.dumps(self.state));(self.root/'plan.json').write_text(json.dumps(self.plan))

    def warmed_sweep(self, protocol='raptr'):
        options = (dict(quorum_store={'batch_generation_poll_interval_ms': 50})
                   if protocol == 'raptr' else dict(dissemination='shared', forward_interval_ms=10))
        duration = dict(warmup_s=15, measure_s=30, drain_s=5)
        config = dict(duration=duration, useful_transaction_bytes=25, committees=[31],
                      host_vcpus=8, protocol_options={protocol:options})
        cell = dict(id='one', protocol=protocol, nodes=31, case='healthy', repeat=1,
                    total_honest_input_tps=2000)
        self.plan = dict(config=config, trials=[cell])
        self.plan['plan_sha256'] = compact_campaign.digest(self.plan)
        row = campaign_execute.trial_row(cell, self.plan)
        archive = {'archive': {'sha256': 'a'*64}}
        bindings = {'common': archive} if protocol == 'raptr' else {'artifacts': {protocol:archive}}
        result = dict(status='completed', warmup_us=15_000_000,
                      cohort=dict(scheduled=60000, admitted=60000, completed=60000,
                                  measurement_us=30_000_000, warmup=dict(duration_us=15_000_000,
                                      completed=30000, outputs_during_measurement=60),
                                  window=dict(completion_count=59940, unique_completion_tps=1998)))
        effective = dict(duration=duration, total_honest_input_tps=2000)
        if protocol == 'raptr':
            effective['node_options'] = options
        else:
            effective.update(options)
            result['controls'] = dict(options, max_block_bytes=1048576)
        self.resolved = self.root/'resolved/one.json'
        self.resolved.parent.mkdir()
        self.resolved.write_text(json.dumps(dict(requested=config, effective=effective)))
        path = self.root/'trials/one/result.json'
        path.write_text(json.dumps(result))
        row.update(status='completed', build_binding_sha256='a'*64,
                   result=dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest()),
                   metrics=sweep_results.metrics(result, row))
        self.state = dict(identity=dict(plan_sha256=self.plan['plan_sha256'], bindings=bindings),
                          status='completed', rows=[row], sweep_schema=1)
        self.save()
        return row

    def test_warmed_replay_checks_profile_build_and_retained_cohort(self):
        row = self.warmed_sweep()
        parser = LogParser(self.root)
        self.assertIn('2000 / n/a / 2000.00', parser.result())
        summary = json.loads(Path(parser.export()['summary']).read_text())
        saved, = summary['rows']
        self.assertEqual((saved['window_all_origin_tps'], saved['goodput_tps']), (2000,1998))
        self.assertEqual(saved['drain_completion_count'], 60)
        for field, altered in (('warmup_s', 10), ('host_vcpus', 4), ('heavy_trace', 0), ('qs_poll_ms', 150),
                               ('profile_sha256', 'b'*64), ('build_binding_sha256', 'b'*64)):
            with self.subTest(field=field):
                self.assertEqual(saved[field], row[field])
                original = row[field]
                row[field] = altered
                self.save()
                with self.assertRaises(ParseError):
                    LogParser(self.root)
                row[field] = original
        path = self.root/'trials/one/result.json'
        result = json.loads(path.read_bytes())
        result['cohort']['warmup']['duration_us'] = 10_000_000
        path.write_text(json.dumps(result))
        row['result']['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.save()
        with self.assertRaisesRegex(ParseError, 'warmup'):
            LogParser(self.root)

    def test_warmed_replay_checks_resolved_moonshot_controls(self):
        self.warmed_sweep('commit-moonshot')
        self.assertEqual(LogParser(self.root).rows[0]['dissemination'], 'shared')
        resolved = json.loads(self.resolved.read_bytes())
        for field, altered in (('duration', dict(warmup_s=0, measure_s=30)), ('dissemination', 'local')):
            with self.subTest(field=field):
                edited = dict(resolved, effective=dict(resolved['effective'], **{field: altered}))
                self.resolved.write_text(json.dumps(edited))
                with self.assertRaises(ParseError):
                    LogParser(self.root)

    def test_censored_and_failed_runs_are_retained_and_rendered(self):
        parser=LogParser(self.root);out=parser.export()
        self.assertIn('>=500.00',out['text']);self.assertIn('latency',out['text'])
        self.assertEqual(len(parser.rows),2)
        self.assertIsNone(parser.rows[0]['end_to_end_p50_ms'])
        result=render(out['summary'],self.root/'figures')
        self.assertEqual(result['rate_points'],1)
        self.assertTrue(all(Path(p).stat().st_size>100 for p in result['files']))

    def test_tampered_result_and_cached_metrics_are_rejected(self):
        self.state['rows'][0]['metrics']={};self.save()
        with self.assertRaisesRegex(ParseError,'metrics'):LogParser(self.root)
        self.state['rows'][0]['metrics']=self.metrics;self.save()
        (self.root/'trials/one/result.json').write_text('{}')
        with self.assertRaisesRegex(ParseError,'changed'):LogParser(self.root)

    def test_download_keeps_raw_logs_excludes_keys_and_refuses_overwrite(self):
        for name in ('keys/secret.json','artifact/build.json','trials/one/node.stdout'):
            p=self.root/name;p.parent.mkdir(exist_ok=True,parents=True);p.write_text('data')
        parser=LogParser(self.root);out=parser.download()
        with tarfile.open(out['archive']) as archive:
            names=archive.getnames()
        self.assertIn('trials/one/node.stdout',names);self.assertNotIn('keys/secret.json',names);self.assertNotIn('artifact/build.json',names)
        with self.assertRaisesRegex(ParseError,'new log archive'):parser.download()

    def test_duplicate_and_unplanned_trial_rejected(self):
        self.state['rows'].append(self.state['rows'][1]);self.save()
        with self.assertRaisesRegex(ParseError,'duplicate'):LogParser(self.root)

    def test_wide_latency_range_uses_log_scale_and_retains_unfinished_cohort(self):
        parser=LogParser(self.root)
        slow=parser.rows[0]
        slow.update(case='silent-first-leader',end_to_end_p50_lower_bound_ms=25000,
                    end_to_end_p95_lower_bound_ms=35000)
        fast=dict(slow,protocol='raptr',case='healthy',completed=100,cohort_status='all_completed',
                  end_to_end_p50_ms=450,end_to_end_p95_ms=650,end_to_end_p50_status='observed',end_to_end_p95_status='observed')
        parser.rows=[fast,slow]
        out=parser.export();result=render(out['summary'],self.root/'figures')
        self.assertEqual(result['scale'],'log')
        svg=Path(next(p for p in result['files'] if p.endswith('.svg'))).read_text()
        self.assertIn('70/100 unfinished at collection',svg)
        self.assertIn('INCOMPLETE',out['text'])
        with self.assertRaises(ValueError):render(out['summary'],self.root/'figures',scale='unknown')


if __name__=='__main__':unittest.main()
