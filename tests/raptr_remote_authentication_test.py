"""Private controller and worker contract. No credentials, sockets or cloud."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import campaign_adapters
import common_cloud_worker as worker
import common_sustained_remote as remote


class WorkerRelay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        prefix = patch.object(worker, 'PREFIX', str(Path(tmp.name)/'host-'))
        prefix.start()
        self.addCleanup(prefix.stop)
        live = patch.object(worker, 'process_matches', return_value=True)
        self.live = live.start()
        self.addCleanup(live.stop)
        self.nonce = 'ab'*16
        self.root = worker.root_for(self.nonce)
        self.node = self.root/'replicas/node-1'
        self.node.mkdir(parents=True)
        self.sigs = [f'{i+1:0128x}' for i in range(4)]
        self.config = dict(run_id=self.nonce*2, deployment_profile=worker.raptr_private_profile(4),
                           transaction_authentication='consensus_only', addresses=list(range(4)))
        self.configure()

    def configure(self):
        worker.write(self.root/'config.json', self.config)
        self.binding = dict(nonce=self.nonce, configuration_sha256=worker.digest(self.root/'config.json'))
        worker.write(self.root/'request.json', dict(self.binding, protocol='raptr', replica=1,
                                                   evaluation_profile=worker.COMPACT))
        worker.write(self.root/'process.json', dict(self.binding, pid=23, pid_start=1))
        self.proof = dict(origin=1, configuration_sha256=self.binding['configuration_sha256'],
                          finite_request_authorization_hex=self.sigs[1])
        worker.write(self.node/'authorization.json', self.proof)

    def call(self, **fields):
        action = 'install-raptr-authorizations' if 'signatures' in fields else 'raptr-authorization'
        return worker.rpc(dict(self.binding, action=action, **fields))

    def test_only_public_signatures_and_idempotent_delivery(self):
        (self.node/'authorization.json').unlink()
        self.assertEqual(self.call(), {'pending': True})
        self.configure()
        self.assertEqual(self.call(), self.proof)
        ack = self.call(signatures=self.sigs)
        self.assertEqual(ack, self.call(signatures=self.sigs))
        self.assertEqual(worker.read(self.node/'authorizations.json'), self.sigs)
        with self.assertRaisesRegex(ValueError, 'replace'):
            self.call(signatures=[self.sigs[2], self.sigs[1], self.sigs[0], self.sigs[3]])
        worker.write(self.root/'arm.json', {})
        with self.assertRaises(ValueError):
            self.call(signatures=self.sigs)

    def test_fail_closed(self):
        for value in (self.sigs[:-1], self.sigs[::-1], self.sigs[:3]+['00'], [self.sigs[1]]*4, None):
            with self.assertRaises(ValueError):
                self.call(signatures=value)
        self.assertFalse((self.node/'authorizations.json').exists())
        for fields in (dict(extra='unrelated'), dict(origin=2), dict(configuration_sha256='00'*32)):
            worker.write(self.node/'authorization.json', dict(self.proof, **fields))
            with self.assertRaises(ValueError):
                self.call()
        self.configure()
        with self.assertRaises(ValueError):
            self.call(configuration_sha256='ff'*32)
        self.live.return_value = False
        with self.assertRaises(ValueError):
            self.call()
        self.live.return_value = True
        self.config['transaction_authentication'] = 'fully_verified'
        self.configure()
        with self.assertRaises(ValueError):
            self.call()
        worker.write(self.root/'aborted.json', {})
        with self.assertRaisesRegex(ValueError, 'aborted'):
            self.call()


class Controller(unittest.TestCase):
    def test_no_relay_after_deadline(self):
        def forbidden(*args, **kwargs):
            self.fail('deadline passed')
        with self.assertRaisesRegex(RuntimeError, 'deadline'):
            remote._relay_raptr_authorizations([{'replica': 0}], forbidden, 'ff'*32, time.monotonic()-1)

    def test_profile_is_explicit_and_client_only(self):
        c = json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        opts = c['protocol_options']['raptr']
        base = campaign_adapters.resolve(c, 'raptr', 4, 1001)
        for bad in (True, None, 'none', 'disabled'):
            opts['transaction_authentication'] = bad
            with self.assertRaises(ValueError):
                campaign_adapters.resolve(c, 'raptr', 4, 1001)
        opts['transaction_authentication'] = 'fully_verified'
        self.assertEqual(campaign_adapters.resolve(c, 'raptr', 4, 1001)['effective'], base['effective'])
        opts['transaction_authentication'] = 'consensus_only'
        selected = campaign_adapters.resolve(c, 'raptr', 4, 1001)
        self.assertEqual(selected['effective'], dict(base['effective'], transaction_authentication='consensus_only'))
        command = campaign_adapters.local_command(selected, dict(binary='node', build_receipt='receipt'), 'run')
        self.assertEqual(command[command.index('--transaction-authentication')+1], 'consensus_only')
