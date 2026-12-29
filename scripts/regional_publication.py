"""Aliyun publication over a managed regional WireGuard mesh."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import select
import subprocess
import threading
import time

import aliyun_bench
import deployment_prepare as prep
import wan_overlay


def _address(host):
    return host['advertised'].split(':')[0]


def _groups(hosts, overlay, interface):
    # The manager binds equal-region peers to VPC addresses and every peer to
    # a distinct WireGuard /32. Reject any inventory that lost that binding.
    regions = {}
    for host in sorted(hosts, key=lambda h: h['replica']):
        if (not host.get('region') or host.get('network_interface') != interface
                or _address(host) != wan_overlay.address(host['replica'], overlay)):
            raise ValueError('publication requires the exact managed overlay')
        regions.setdefault(host['region'], []).append(host)
    if len(hosts) != overlay['nodes']:
        raise ValueError('publication requires the entire monitored committee')
    return list(regions.values())


def _arguments(connection, request):
    # Keep the helper on the SSH control channel. The seed only sends archive
    # bytes and has no way to supply code, paths or digest values to recipients.
    helper = Path(__file__).with_name('publication_relay.py').read_text()
    return [connection.python(), '-I', '-B', '-c', helper, json.dumps(request)]


@contextmanager
def _serving(connection, request):
    argv = connection.argv(_arguments(connection, request))
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            yield child
            if child.wait(timeout=35):
                raise RuntimeError(f"regional publication failed at replica {connection.host['replica']}")
        finally:
            child.stdin.close()
            if child.poll() is None:
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()


def _port(child):
    # Bound both the first byte and a stalled partial response.
    deadline = time.monotonic() + 30
    raw = b''
    while len(raw) < 6 and not raw.endswith(b'\n'):
        if not select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError('regional publication listener not ready')
        data = os.read(child.stdout.fileno(), 6 - len(raw))
        if not data:
            break
        raw += data
    if not raw.endswith(b'\n') or not raw[:-1].isdigit() or not 1024 <= int(raw) <= 65535:
        raise ValueError('invalid regional publication listener')
    return int(raw)


class Transfer:
    def __init__(self, groups, interface, connect, workers, guard):
        self.groups = groups
        self.interface = interface
        self.connect = connect
        self.workers = workers
        self.guard = guard

    def distribute(self, archive, destination, digest, prepare=None):
        archive = Path(archive)
        if prep.sha(archive) != digest:
            raise ValueError('regional publication archive changed')
        request = dict(path=destination, size=archive.stat().st_size, sha256=digest,
                       interface=self.interface)
        leaders = [group[0] for group in self.groups]
        replicas = {host['replica'] for host in leaders}
        peers = [host for group in self.groups for host in group[1:]]

        def stage(host):
            connection = self.connect(host)
            if prepare:
                prepare(connection)
            if host['replica'] in replicas:
                connection.upload(archive, destination)

        def receive(host):
            connection = self.connect(host)
            seed, port = routes[host['region']]
            args = _arguments(connection, dict(request, local=_address(host), seed=seed, port=port))
            connection.command(args, capture_output=True, timeout=90)

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            list(pool.map(stage, leaders + peers))
            with ExitStack() as servers:
                listeners = {}
                for leader, *others in self.groups:
                    if others:
                        self.guard()
                        connection = self.connect(leader)
                        params = dict(request, local=_address(leader), peers=list(map(_address, others)))
                        listeners[leader['region']] = (_address(leader), servers.enter_context(_serving(connection, params)))
                routes = {region: (ip, _port(child)) for region, (ip, child) in listeners.items()}
                list(pool.map(receive, peers))


def publish_all(inventory, overlay, nonce, protocols, publish, guard):
    prep.validate_hosts(inventory)
    hosts = inventory['hosts']
    interface = wan_overlay.identity(nonce)[0]
    groups = _groups(hosts, overlay, interface)
    locks = {host['replica']: threading.Lock() for host in hosts}
    cancelled = threading.Event()

    def check():
        if cancelled.is_set():
            raise RuntimeError('another publication failed')
        guard()

    class Connection(aliyun_bench.Connection):
        def command(self, arguments, **kwargs):
            # Two releases can reach the same replica at once. Serialize the
            # first authentication and the writes on its one shared master.
            with locks[self.host['replica']]:
                check()
                return super().command(arguments, **kwargs)

    keys = {p: 'common' if p in ('delugi', 'raptr') else p for p in protocols}
    distinct = {key: protocol for protocol, key in keys.items()}
    concurrency = min(2, len(distinct))
    with aliyun_bench.campaign_connections(Connection) as factory:
        transfer = Transfer(groups, interface, factory, 16 // concurrency, check)
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = {key: pool.submit(publish, p, transfer) for key, p in distinct.items()}
            try:
                for future in as_completed(futures.values()):
                    future.result()
            except BaseException:
                cancelled.set()
                for future in futures.values():
                    future.cancel()
                raise
            return {p: futures[key].result() for p, key in keys.items()}
