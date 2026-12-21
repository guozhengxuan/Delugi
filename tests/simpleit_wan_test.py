"""WAN replay is local-only. Its estimates must not erase the missing edges."""
import asyncio
import errno
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import run_simpleit_local
import simpleit_wan
import uniform_replay


def ring(regions, rtt):
    return dict(regions=list(regions), observed_rtt=[
        dict(source=i, destination=(i + 1) % len(regions), protocol_role_index=k,
             median_rtt_ms=value, samples_ms=[value] * 20)
        for k in range(3) for i, value in enumerate(rtt)])


class RingModelTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'ring.json'

    def load(self, data):
        self.path.write_text(json.dumps(data))
        return simpleit_wan.replay_model(self.path, len(data['regions']))

    def test_full_size_uses_raw_samples_and_separates_imputed_pairs(self):
        data = ring('a'*10+'b'*10+'c'*10+'d'*10+'e'*10, ([.2]*9+[10])*5)
        model = self.load(data)
        self.assertEqual(model['source_sha256'], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertFalse(model['measured_wan'])
        self.assertEqual(model['echo_samples'], 3000)
        self.assertEqual(model['sampled_directed_edges'], 50)
        self.assertEqual(len(model['regional_pairs']), 15)
        self.assertEqual(sum(p['basis'] == 'shortest_sampled_path'
                             for p in model['regional_pairs']), 5)
        self.assertEqual(model['matrix_ms'][0][0], 0)
        self.assertEqual(model['matrix_ms'][0][1], .1)
        self.assertEqual(model['matrix_ms'][0][19], 5)
        self.assertEqual(model['matrix_ms'][20][0], 10)

    def test_never_replace_direct_measurement_with_a_shortcut(self):
        model = self.load(ring('abcd', [80, 2, 4, 6]))
        self.assertEqual(model['matrix_ms'][0], [0, 40, 5, 3])
        self.assertEqual(model['matrix_ms'][1][3], 3)
        self.assertEqual(model['matrix_ms'][3][1], 3)

    def test_rejects_unknown_stale_and_malformed_inputs(self):
        for key, value in [('source', 1), ('protocol_role_index', 3),
                           ('median_rtt_ms', 1.5), ('samples_ms', [1]*19),
                           ('samples_ms', [float('nan')]*20)]:
            data = ring('abcd', [1]*4)
            data['observed_rtt'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.load(data)
        with self.assertRaisesRegex(ValueError, 'intra-region'):
            self.load(ring('abac', [10]*4))
        with self.assertRaisesRegex(ValueError, 'bounds'):
            self.load(ring('abcd', [1500]*4))
        self.load(ring('abcd', [1]*4))
        with self.assertRaisesRegex(ValueError, 'one region'):
            simpleit_wan.replay_model(self.path, 50)
        self.path.write_bytes(b' ' * (1_048_576 + 1))
        with self.assertRaisesRegex(ValueError, '1 MiB'):
            simpleit_wan.replay_model(self.path, 4)

    def test_exclusive_replay_mode(self):
        self.load(ring('abcd', [1]*4))
        for opt in ({'uniform_delay_ms': 0, 'uniform_egress_mbps': 1}, {}):
            with self.assertRaises(ValueError):
                run_simpleit_local.execute(None, 'simpleit-mempool', None, wan_ring=self.path, **opt)
        with self.assertRaisesRegex(ValueError, 'Mempool'):
            run_simpleit_local.execute(None, 'simpleit-dispersed', None, wan_ring=self.path,
                                       uniform_egress_mbps=1000)

    def test_matrix_proxy_preserves_roles_and_skips_busy_ports(self):
        # Test the real route construction without opening a listening socket.
        with patch.dict(os.environ):
            os.environ.pop('DELUGI_NETWORK_DELAY_MS', None)
            os.environ.pop('DELUGI_SHAPER_CONTROL', None)
            calls = []

            class Server:
                def close(self):
                    pass

                async def wait_closed(self):
                    pass

            async def bind(callback, host, port, *, reuse_address):
                self.assertEqual(host, '127.0.0.1')
                self.assertFalse(reuse_address)
                calls.append(port)
                if port == 16001:
                    raise OSError(errno.EADDRINUSE, 'in use')
                return Server()

            roles = [['127.0.0.1:16000'], ['127.0.0.1:30000']]
            with patch.object(asyncio, 'start_server', bind):
                proxy = uniform_replay.start_matrix_roles(roles, [[0, 17], [12, 0]], 1000)
                try:
                    self.assertEqual(proxy.routes[0][0], roles[0])
                    self.assertEqual(proxy.routes[1][1], roles[1])
                    self.assertEqual(proxy.routes[0][1], ['127.0.0.1:16002'])
                    self.assertEqual(proxy.routes[1][0], ['127.0.0.1:16003'])
                    self.assertEqual(proxy.delay_matrix_ms, [[0, 17], [12, 0]])
                    self.assertEqual(calls, [16001, 16002, 16003])
                finally:
                    proxy.close()
            self.assertFalse(proxy.thread.is_alive())
