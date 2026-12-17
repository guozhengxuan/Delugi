"""Offline checks only. Fake listeners, processes, TLS pins and counter records."""
import argparse
import contextlib
import copy
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_simpleit_local as simple
import uniform_replay as replay
from baselines import mysticeti


def address(port):
    return f"127.0.0.1:{port}"


@contextlib.contextmanager
def fake_listeners():
    ports = itertools.count(20000)

    async def listen(callback, host, port):
        server = mock.Mock(wait_closed=mock.AsyncMock())
        sock = mock.Mock()
        sock.getsockname.return_value = (host, next(ports))
        server.sockets = [sock]
        return server

    with mock.patch.object(replay.asyncio, "start_server", side_effect=listen):
        yield


def connection(src, dst, *, closed=True):
    def counters():
        return {"forwarded_bytes": 100, "forwarded_chunks": 1, "forward_delay_sum_us": 10040,
                "forward_delay_min_us": 10040}
    return {"source_replica": src, "destination_replica": dst, "closed": closed,
            "requested_delay_ms": {"client_to_replica": 10, "replica_to_client": 10},
            "client_to_replica": counters(), "replica_to_client": counters()}


class ReplayTests(unittest.TestCase):
    def setUp(self):
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for key in ("DELUGI_NETWORK_DELAY_MS", "DELUGI_SHAPER_CONTROL"):
            os.environ.pop(key, None)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_no_implicit_shaping_or_double_shaping(self):
        parser = argparse.ArgumentParser()
        replay.add_arguments(parser)
        args = parser.parse_args([])
        self.assertFalse(replay.enabled(args.uniform_delay_ms, args.uniform_egress_mbps))
        self.assertTrue(replay.enabled(10, 20))
        self.assertEqual(replay.matrix(2, 10), [[0, 10], [10, 0]])
        for invalid in ((10, None), (None, 20), (float("nan"), 20), (0, float("inf")), (-1, 20), (5, 0)):
            with self.assertRaises(ValueError):
                replay.enabled(*invalid)
        os.environ["DELUGI_SHAPER_CONTROL"] = "enabled"
        with self.assertRaisesRegex(ValueError, "host shaping"):
            replay.enabled(10, 20)

    def test_bidirectional_connection_and_inactive_peer(self):
        # One TCP connection per unordered pair covers all six directed paths.
        peers = [0, 2, 3]
        report = {"delay_matrix_ms": replay.matrix(4, 10), "source_egress_mbps": 20,
                  "thread_stopped": True, "source_serialized_bytes": [200, 0, 200, 200],
                  "connections": [connection(i, j) for i, j in itertools.combinations(peers, 2)]
                                 + [dict(connection(1, 2), error="absent leader")]}
        report["connections"][0]["error"] = "shutdown reset"
        summary = replay.validate(report, peers)
        self.assertEqual(summary["active_directed_paths"], 6)
        self.assertEqual(summary["forwarded_bytes"], 600)
        for change, expected in (({"forwarded_bytes": 0}, "unobserved"), ({"forward_delay_min_us": 9997}, "before")):
            altered = copy.deepcopy(report)
            altered["connections"][0]["replica_to_client"].update(change)
            with self.assertRaisesRegex(ValueError, expected):
                replay.validate(altered, peers)
        report["source_serialized_bytes"][2] = 199
        with self.assertRaisesRegex(ValueError, "serialization"):
            replay.validate(report, peers)
        report["source_serialized_bytes"][2] = 200
        report["role_backends"] = [[address(8000 + i)] for i in range(4)]
        report["role_routes_by_source"] = [report["role_backends"]] * 4
        with self.assertRaisesRegex(ValueError, "direct remote"):
            replay.validate(report, peers)

    def test_failed_launch_retains_raw_evidence_and_closes_proxy(self):
        with fake_listeners():
            proxy = replay.start([address(20000), address(20001)], 10, 20, exclude=[address(20002)])
            self.assertEqual(proxy.addresses_by_source, [[address(20000), address(20003)],
                                                         [address(20004), address(20001)]])
            with self.assertRaisesRegex(ValueError, "unobserved"):
                replay.finish(proxy, self.root, [0, 1])
        self.assertTrue(json.loads((self.root / "proxy.json").read_text())["thread_stopped"])

    def test_all_simpleit_roles_move_together_and_keep_certificate_pins(self):
        committee = {"authorities": {}}
        tls, pins, roles = {}, {}, []
        for i in range(4):
            row = [address(5000 + 6 * i + x) for x in range(6)]
            roles.append(row)
            pins.update({addr: f"cert-{i}" for addr in row})
            committee["authorities"][str(3-i)] = {
                "node_id": i, "stake": 1, "bls_pubkey_g2": f"test-{i}",
                "consensus": {"consensus_to_consensus": row[0]},
                "primary": {"primary_to_primary": row[1], "worker_to_primary": row[2]},
                "workers": {"0": {"primary_to_worker": row[3], "transactions": row[4], "worker_to_worker": row[5]}}}
        for i in range(4):
            path = self.root / f"tls-{i}.json"
            path.write_text(json.dumps({"destinations": pins}))
            tls[str(i)] = str(path)
        config = self.root / "public-config.json"
        config.write_text(json.dumps({"committee": "original", "observers": [0, 2, 3]}))
        run = {"tls_configurations": tls}
        with fake_listeners():
            proxy = replay.start_roles(roles, 10, 20)
            self.addCleanup(proxy.close)
            self.assertEqual(len(proxy.servers), 4 * 3 * 6)
            self.assertEqual(len(proxy.egress), 4)
            configs = simple.route_configurations(run, self.root, committee, config, proxy)
            proxy.close()
        for i, path in enumerate(configs):
            local = json.loads(path.read_text())
            self.assertEqual(local["observers"], [0, 2, 3])
            routed = json.loads(Path(local["committee"]).read_text())
            fields = simple.role_fields(routed)
            self.assertEqual([[g[f] for g, f in row] for row in fields], proxy.routes[i])
            destinations = json.loads(Path(tls[str(i)]).read_text())["destinations"]
            self.assertEqual(set(destinations) & set(pins), set(roles[i]))
            self.assertEqual(destinations, {addr: f"cert-{j}" for j, row in enumerate(proxy.routes[i]) for addr in row})
            self.assertEqual(proxy.routes[i][i], roles[i])
            self.assertEqual(routed["authorities"]["3"]["bls_pubkey_g2"], "test-0")
        self.assertEqual(json.loads(config.read_text())["committee"], "original")

    def test_mysticeti_no_silent_leader_with_another_fault(self):
        parser = mysticeti.argument_parser()
        for extra in (["--pause-replica", "0"], ["--omit-replica", "1"], ["--faulty-replica", "0"], ["--legacy-window"]):
            with self.assertRaises(ValueError):
                mysticeti.active_replicas(parser.parse_args(["--silent-first-leader", *extra]))
        self.assertEqual(mysticeti.active_replicas(parser.parse_args(["--faulty-replica", "1"])), [0, 1, 2, 3])

    def test_mysticeti_silent_launch_preserves_native_ids_and_signed_transport(self):
        output = self.root / "trial"
        active = [0, 2, 3]
        argv = ["mysticeti.py", "--source-build-receipt", "mock", "--output", str(output),
                "--population-profile", "compact-n10-n50-v1", "--warmup", "0", "--silent-first-leader",
                "--uniform-delay-ms", "10", "--uniform-egress-mbps", "20", "--bound-ms", "100", "--rate", "100"]

        def genesis(*a, **kw):
            root = output / "genesis"
            root.mkdir()
            public = "identifiers:\n"
            for i in range(4):
                public += f"- network_address: 127.0.0.1:{1500+i}\n  metrics_address: 127.0.0.1:{1504+i}\n"
                (root / f"private-config-{i}.yaml").touch()
            params = (output / "node-parameters.yaml").read_text()
            (root / "public-config.yaml").write_text(public + "parameters:\n" + params)

        def spawn(*a, **kw):
            process = mock.Mock(pid=25, returncode=-15)
            process.poll.return_value = None
            return process

        with fake_listeners(), mock.patch.object(sys, "argv", argv), mock.patch("builtins.print"), \
                mock.patch.object(mysticeti.platform, "system", return_value="test"), \
                mock.patch.object(mysticeti.platform, "platform", return_value="test"), \
                mock.patch.object(mysticeti.platform, "processor", return_value="test"), \
                mock.patch.object(mysticeti, "select_runtime", return_value=("binary", "cli")), \
                mock.patch.object(mysticeti, "run_logged", side_effect=genesis), \
                mock.patch.object(mysticeti, "allocate_ports", return_value=list(range(2300, 2308))), \
                mock.patch.object(mysticeti.subprocess, "Popen", side_effect=spawn) as launched, \
                mock.patch.object(mysticeti, "snapshots", return_value=[]) as snapshots, \
                mock.patch.object(mysticeti.network_delay, "configure_from_environment") as configure, \
                mock.patch.object(mysticeti, "wait_alive", side_effect=RuntimeError("mock stop")):
            self.assertEqual(mysticeti.main(), 1)
        configure.assert_not_called()
        snapshots.assert_called_once_with([2300 + 4 + i for i in active])
        report = json.loads((output / "proxy.json").read_text())
        manifest = json.loads((output / "manifest.json").read_text())
        self.assertIn("mock stop", manifest["error"])
        self.assertEqual(manifest["silent_leader"]["replica"], 1)
        self.assertEqual(manifest["settings"]["configured_per_authority_rate"], [34, 0, 33, 33])
        for i, call in zip(active, launched.call_args_list, strict=True):
            cmd = call.args[0]
            self.assertEqual(cmd[-2:], ["--id", str(i)])
            self.assertEqual(call.kwargs["env"]["BENCHMARK_HONEST_ORIGINS"], "0,2,3")
            config = json.loads(Path(cmd[cmd.index("--config")+1]).read_text())
            public = Path(config["public_config_path"]).read_text()
            self.assertIn("port_mode: explicit_signed", public)
            self.assertIn("nanos: 100000000", public)
            self.assertIn("enable_synchronizer: false", public)
            for j in range(4):
                self.assertIn(f"network_address: {report['proxy_addresses_by_source'][i][j]}\n", public)
                self.assertIn(f"metrics_address: 127.0.0.1:{2304+j}\n", public)


if __name__ == "__main__":
    unittest.main()
