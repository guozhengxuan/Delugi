"""Offline release round-trip, identity checks and pre-dispatch guards."""
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import build_unified_native as builder
import campaign_execute
import common_artifact
import compact_campaign
import counterpart_artifacts as artifacts
import sweep_artifacts
import unified_publication
import run_raptr_sustained as raptr


class SweepRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def receipt(self):
        path = self.root/'unified-build.json'
        stamp = {'format':artifacts.UNIFIED_FORMAT, 'profile':'release', 'status':'built',
            'rustc':f'release: {builder.RUST}\nhost: {unified_publication.TARGET}',
            'sources':builder.inputs(),'lock_sha256':artifacts.digest(ROOT/builder.LOCK),
            'upstream_raptr':builder.RAPTR_ARCHIVE_SHA,'dev_package_profiles':builder.DEV_PACKAGE_PROFILES,
            'command':['cargo','build','--locked','--release'],'environment':{'RUSTFLAGS':'--cfg tokio_unstable'},
            'compiled_features':{'delugi-core':['rocksdb-records'],'raptr-qs':['rocksdb-backend'],
                                 'delugi-moonshot':['simpleit-lanes']},
            'compiled_repo_inputs':{'raptr-shared-node':['node/src/shared_main.rs','core/delugi/src/factory.rs',
                                    'core/raptr/node/src/factory.rs']}, 'artifacts':{}}
        for roles in artifacts.UNIFIED_BINARIES.values():
            for name in set(roles.values()):
                binary = self.root/name
                data = bytearray(64)
                data[:7] = b'\x7fELF\x02\x01\x01'
                data[16:20] = b'\x03\x00\x3e\x00'
                binary.write_bytes(data+name.encode())
                binary.chmod(0o755)
                stamp['artifacts'][name] = {'file':name,'sha256':artifacts.digest(binary),'bytes':binary.stat().st_size}
                stamp['compiled_features'][name] = ['benchmark']
        path.write_text(json.dumps(stamp))
        return path

    def release(self):
        receipt = self.receipt()
        out = self.root/'release'
        # ELF headers are fixtures. Never execute them. All source/hash guards still run.
        verify = common_artifact.verify
        with patch.object(common_artifact,'verify',side_effect=lambda directory,host,**kw: verify(directory,**kw)):
            sweep_artifacts.pack(receipt,out)
        return receipt, out.rename(self.root/'relocated')

    def test_full_catalog_and_tampering(self):
        receipt, moved = self.release()
        catalog = self.root/'catalog.json'
        sweep_artifacts.bind(moved,receipt,catalog)
        roles = campaign_execute.read(catalog)
        self.assertEqual(set(roles),campaign_execute.catalog_keys(compact_campaign.ALL_PROTOCOLS))
        index = json.loads((moved/'index.json').read_text())
        self.assertEqual(index['native_suffix'], '.tar.gz')
        for name, sha in index['native'].items():
            path = moved/(name+'.tar.gz')
            self.assertEqual(Path(roles[name]['unified_archive']), path)
            self.assertEqual(artifacts.digest(path), sha)
            self.assertEqual(path.read_bytes()[:2], b'\x1f\x8b')
        index['receipt_sha256']='0'*64
        (moved/'index.json').write_text(json.dumps(index))
        with self.assertRaisesRegex(ValueError,'differs from unified receipt'):
            sweep_artifacts.bind(moved,receipt,self.root/'bad-index.json')
        name='autobahn-blips'
        with self.assertRaisesRegex(ValueError,'hash changed'):
            campaign_execute.validate_artifacts({'protocols':[name]},{name:dict(roles[name], sha256='0'*64)})
        with Path(roles[name]['unified_archive']).open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaises(ValueError):
            campaign_execute.validate_artifacts({'protocols':[name]},{name:roles[name]})

    def test_legacy_raw_catalog_binds_without_fallback_between_formats(self):
        receipt, moved = self.release()
        index = campaign_execute.read(moved/'index.json')
        for name in index['native']:
            archive = moved/(name+'.tar.gz')
            raw = moved/(name+'.tar')
            raw.write_bytes(gzip.decompress(archive.read_bytes()))
            index['native'][name] = artifacts.digest(raw)
            if name != 'mysticeti-c':
                archive.unlink()
        index.pop('native_suffix')
        (moved/'index.json').write_text(json.dumps(index))
        catalog = self.root/'legacy.json'
        with self.assertRaisesRegex(ValueError, 'ambiguous native archive'):
            sweep_artifacts.bind(moved, receipt, catalog)
        self.assertFalse(catalog.exists())
        (moved/'mysticeti-c.tar.gz').unlink()
        sweep_artifacts.bind(moved, receipt, catalog)
        roles = campaign_execute.read(catalog)
        for name, sha in index['native'].items():
            self.assertEqual(roles[name], {'unified_archive': str(moved/(name+'.tar')), 'sha256': sha})

    def test_lease_accounts_for_refined_repeats_and_provider_wan(self):
        plan={'trials':[{'nodes':10}]*6, 'config':{'refinement':{'max_points':3},'repeats':3,
              'protocols':list(compact_campaign.ALL_PROTOCOLS), 'network':{'validator_egress_mbps':100},
              'duration':{'measure_s':60,'drain_s':15}}}
        lease={'lifetime_hours':2,'internet_max_bandwidth_out':20}
        with self.assertRaisesRegex(ValueError,'78 possible'):
            campaign_execute.check_lease_window(plan,10,[lease],1800)
        lease['lifetime_hours']=3
        campaign_execute.check_lease_window(plan,10,[lease],1800)
        with self.assertRaisesRegex(ValueError,'WAN egress'):
            campaign_execute.check_lease_window(plan,10,[lease],1800,observed_wan=True)

    def test_raptr_explicit_larger_streaming_envelope(self):
        options={'limits':{'max_journal_bytes':12*1024**3}}
        args={'nodes':10,'rate':64000,'duration_ms':60000,'useful_bytes':512,
              'addresses':[f'10.0.0.{i}:8000' for i in range(1,11)]}
        cfg=raptr.make_config(self.root,**args,node_options=options)
        self.assertEqual(cfg['limits']['max_journal_bytes'],12*1024**3)
        self.assertEqual(raptr.make_config(self.root,**args)['limits']['max_journal_bytes'],4*1024**3)
        options['limits']['max_journal_bytes']+=1
        with self.assertRaises(ValueError):
            raptr.make_config(self.root,**args,node_options=options)


if __name__=='__main__':
    unittest.main()
