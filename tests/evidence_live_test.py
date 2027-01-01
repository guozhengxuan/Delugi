"""Exercise the shared live controller/guest export boundary locally, with no SSH."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import aliyun_bench as cloud
import common_capture
import common_cloud_worker as worker
import common_sustained_remote as common
import deployment_prepare as prep
import evidence_dedup as dedup
import moonshot_remote as moonshot
import remote_native as native
from robustness import wan_publication


NONCE = 'a' * 32
PLAN = 'b' * 64
GUEST = threading.local()


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value, separators=(',', ':')).encode())
    return prep.sha(path)


class Loopback:
    """Each command runs the normal guest handler against that member's public fixtures."""
    payload_dedup = True

    def __init__(self, root):
        self.root = root
        self.calls = []
        put(root/'owner.json', dict(nonce=NONCE, plan_sha256=PLAN))
        put(root/'keys'/'private', b'must never be transferred')

    def python(self):
        return sys.executable

    def rpc_native(self, root, request):
        GUEST.root = self.root
        return native.rpc(request)

    def command(self, command, *, input, stdout, stderr, timeout):
        request = json.loads(input)
        self.calls.append(request)
        GUEST.root = self.root
        GUEST.buffer = stdout
        if command[-1].endswith('common_cloud_worker.py'):
            worker.export(request)
        elif command[-1].endswith('common_capture.py'):
            common_capture.send(request, stdout)
        elif command[-2].endswith('moonshot_remote.py'):
            moonshot.export(request, stdout)
        elif command[-2].endswith('remote_native.py'):
            native.export_evidence(request, stdout)
        else:
            raise AssertionError(command)


class LiveEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.hosts = [dict(replica=i, python_executable=sys.executable,
                           artifact=dict(directory='/artifact'), binary=dict(sha256='c'*64))
                      for i in range(2)]
        for module in (native, worker):
            self.enterContext(patch.object(module, 'root_for', lambda nonce: GUEST.root))
        self.enterContext(patch.object(worker, 'sys', SimpleNamespace(stdout=GUEST)))

    def setup_trial(self, name):
        root = self.root/name
        root.mkdir()
        return root, {i: Loopback(root/f'guest-{i}') for i in range(2)}

    def check_shared(self, output, connections, records):
        self.assertEqual(set(records), {0, 1})
        self.assertGreater(sum(r['references'] for r in records.values()),
                           sum(r['supplied'] for r in records.values()))
        for i, connection in connections.items():
            self.assertEqual([r['payload_dedup']['phase'] for r in connection.calls], ['inventory', 'fetch'])
            self.assertEqual(records[i]['format'], dedup.FORMAT)
            self.assertFalse((output/f'host-{i}'/'keys').exists())
        self.assertFalse(list(output.glob('payload-replay-*')))

    def test_live_connection_types(self):
        for cls in (cloud.Connection, native.Connection, prep.Connection):
            self.assertTrue(dedup.enabled([cls({})]))
        self.assertFalse(dedup.enabled([cloud.Connection({}), object()]))

    def test_raptr_live_plan_references_and_log_sampling(self):
        output, connections = self.setup_trial('raptr')
        tx = b'transaction'*28
        identity = dict(native_transaction_bcs_hex=tx.hex(), request_id=hashlib.sha256(tx).hexdigest())
        for i, guest in connections.items():
            root = guest.root
            put(root/'resource-summary.json', dict(status='completed', cleanup_confirmed=True))
            put(root/'request.json', dict(replica=i, protocol='raptr', evaluation_profile=worker.COMPACT))
            put(root/'verification.json', dict(verified=True, signer=i))
            put(root/'node.stdout', b'optional')
            directory = root/'replicas'/f'node-{i}'
            put(directory/'planned.jsonl', json.dumps(dict(identity, sequence=0)).encode()+b'\n')
            entry = dict(eligible=True, first_seen=True, native_transaction_bcs_hex=tx.hex(),
                         origin=0, own_credit=i == 0, request_id=identity['request_id'], sequence=0)
            batch = dict(first_occurrence=True, key={'id': 42}, native_info_bcs_hex='fe'*60,
                         transactions=[entry])
            put(directory/'output.jsonl', dict(append_us=777+i, batches=[batch]))
        records = common._raptr_exports(self.hosts, connections, NONCE, output, {'selected_replicas': [0]})
        self.check_shared(output, connections, records)
        for i, guest in connections.items():
            path = Path('replicas')/f'node-{i}'/'output.jsonl'
            files = output/f'host-{i}'/'files'
            self.assertEqual((files/path).read_bytes(), (guest.root/path).read_bytes())
            self.assertEqual((files/'node.stdout').exists(), i == 0)
            self.assertEqual((files/'verification.json').read_bytes(), (guest.root/'verification.json').read_bytes())
            self.assertFalse((files/'keys').exists())
        (connections[0].root/'verification.json').unlink()
        with self.assertRaisesRegex(ValueError, 'verified Raptr'):
            connections[0].command(['common_cloud_worker.py'], input=json.dumps(connections[0].calls[0]),
                                   stdout=None, stderr=None, timeout=1)

    def test_delugi_live_publication_allowlist(self):
        output, connections = self.setup_trial('delugi')
        self.enterContext(patch.object(common_capture, 'Path', lambda _: GUEST.root))
        schedule = b'same schedule\n'
        for i, guest in connections.items():
            root = guest.root
            put(root/'config.json', {})
            signature = put(root/'publication/schedule.txt', schedule)
            put(root/'run.json', dict(nonce=NONCE, publication_schedule_sha256=signature,
                                      arguments=['--config', str(root/'config.json'), '--id', str(i)]))
            put(root/'process.json', dict(nonce=NONCE, exit_code=0))
            for name in wan_publication.names(i):
                put(root/'publication'/name, f'ledger-{i}\n'.encode())
        def meta(i):
            return dict(protocol='delugi', nonce=NONCE, replica=i, publication_schedule_sha256=signature)
        def merge(member, i, transfer):
            self.assertEqual({p.name for p in member.iterdir()}, {'schedule.txt', *wan_publication.names(i)})
            wan_publication.merge_member(output, member, i, schedule)
            return transfer
        transfers = common._receive_publications(output, self.hosts, lambda h: connections[h['replica']],
                                                 meta, merge)
        self.check_shared(output, connections, transfers)
        for i in connections:
            self.assertEqual((output/f'replica-{i}.csv').read_bytes(), f'ledger-{i}\n'.encode())

    def test_native_live_ledger_times_preserved_and_no_double_encoding(self):
        for protocol in ('autobahn', 'simpleit-mempool', 'mysticeti'):
            with self.subTest(protocol=protocol):
                output, connections = self.setup_trial(protocol)
                cfg = dict(population_profile='compact-n10-n50-v1', case='healthy', faulty=[],
                           omit_replica=None, pause_replica=None, useful_bytes=25)
                selected = dict(hosts=self.hosts, protocol=protocol, nonce=NONCE, settings=cfg)
                result = dict(hosts={i: {} for i in connections}, dispatch={'failures': {}},
                              log_sampling={'selected_replicas': [1]})
                requests = {}
                paths = {}
                for i, guest in connections.items():
                    requests[i] = dict(protocol=protocol, host=self.hosts[i], nonce=NONCE,
                                       plan_sha256=PLAN, settings=cfg)
                    put(guest.root/'result.json', dict(status='completed', replica=i))
                    put(guest.root/'logs/validator.log', b'optional')
                    paths[i] = {'simpleit-mempool': f'fixture/observer-{i}/output.jsonl',
                                'autobahn': 'observer/outputs.spool',
                                'mysticeti': 'cohort.jsonl'}[protocol]
                    put(guest.root/paths[i], dict(event='materialized', request_id='ab'*32,
                                             origin_eligible=bool(i), materialized_us=21+i))
                native._live_exports(output, selected, connections, output, requests, result, PLAN)
                self.check_shared(output, connections, {i: v['evidence'] for i,v in result['hosts'].items()})
                for i, guest in connections.items():
                    path = output/f'host-{i}'
                    self.assertEqual((path/paths[i]).read_bytes(), (guest.root/paths[i]).read_bytes())
                    self.assertEqual((path/'logs/validator.log').exists(), i == 1)
                    self.assertTrue(all('wire_codec' not in req for req in guest.calls))

    def test_moonshot_live_restores_files_before_replay_binding_check(self):
        output, connections = self.setup_trial('commit-moonshot')
        result = dict(ready={}, arms={}, authentication={})
        requests = {}
        for i, guest in connections.items():
            root, observer = guest.root, guest.root/f'observer-{i}'
            request = requests[i] = dict(protocol=moonshot.PROFILE, nonce=NONCE, plan_sha256=PLAN,
                run_id='4'*64, host=self.hosts[i], settings=dict(active=[0, 1]),
                config_sha256=put(root/moonshot.CONFIG, {}))
            result['ready'][i] = dict(pid=i+1)
            put(observer/'ready.json', result['ready'][i])
            put(root/'process.json', dict(nonce=NONCE, pid=i+1, binary_sha256='c'*64,
                                          owned_group_cleanup={'group_empty': True}, exit_code=0))
            result['arms'][i] = dict(arm={}, sha256=put(root/'arm.json', {}))
            index = moonshot.archive_index(request, result['arms'][i]['sha256'])
            put(root/moonshot.ARCHIVE, index)
            summary = dict(final_sha256=put(observer/'final.json', {}),
                           evidence_sha256=put(observer/'evidence.json', {}),
                           output_sha256=put(observer/'output.jsonl', dict(request_ids=['ab'*64], append_us=5+i)))
            replay = dict(run_id=request['run_id'], verified_observers=[i], observers={str(i):summary})
            result['authentication'][i] = dict(index=index,
                replay_sha256=put(root/(moonshot.REPLAY+'.stdout'), replay))
            put(root/(moonshot.REPLAY+'.stderr'), b'')
        records = moonshot._live_exports(output, self.hosts, connections, output, requests, 900, result)
        self.check_shared(output, connections, {i:v['stream'] for i,v in records.items()})
        for i, guest in connections.items():
            name = f'observer-{i}/output.jsonl'
            self.assertEqual((output/name).read_bytes(), (guest.root/name).read_bytes())
        put(output/'host-0/observer-0/output.jsonl', {})
        with self.assertRaisesRegex(ValueError, 'signed Moonshot'):
            moonshot.check_collection(output/'host-0', requests[0], result['ready'][0], result['arms'][0],
                                      result['authentication'][0])


if __name__ == '__main__':
    unittest.main()
