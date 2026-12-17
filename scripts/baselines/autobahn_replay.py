"""Per-validator native committee views for the four-node local replay."""
import asyncio
import copy
import hashlib
import json
from pathlib import Path

from run_tcp_delay import DelayProxy, address_tuple, validate_delay_matrix

REGIONAL_TRACE = Path(__file__).resolve().parents[2]/'benchmark/fixtures/regional-replay/network-matrix.json'
# The fault fixture places native identity 1 in Singapore.
PLACEMENT = (1, 0, 2, 3)


def link_profile(name, uniform_ms=10):
    if name == 'uniform':
        if type(uniform_ms) is not int or not 0 <= uniform_ms <= 1000:
            raise ValueError('invalid uniform link delay')
        return {'name': name, 'matrix_ms': [[0 if i == j else uniform_ms for j in range(4)] for i in range(4)]}
    if name != 'regional':
        raise ValueError('unexpected Autobahn link profile')
    data = REGIONAL_TRACE.read_bytes()
    trace = json.loads(data)
    rtt = {(e['from'], e['to']): e['median_ms'] for e in trace['directed_rtt']}
    matrix = [[0 if i == j else (rtt[i, j] + rtt[j, i]) / 4 for j in PLACEMENT] for i in PLACEMENT]
    return {'name': name, 'matrix_ms': validate_delay_matrix(matrix, 4),
            'regions_by_native_id': [trace['regions'][i] for i in PLACEMENT],
            'rtt_source': 'benchmark/fixtures/regional-replay/network-matrix.json',
            'rtt_source_sha256': hashlib.sha256(data).hexdigest()}


def endpoints(authority):
    return (authority['consensus'], authority['primary'], authority['workers']['0'])


class Replay(DelayProxy):
    def __init__(self, root, names, links, inactive, stress_proxy, egress_mbps, uniform_ms=10):
        self.root = root
        self.names = names
        self.committee = json.loads((root/'committee.json').read_text())
        self.inactive = set(inactive)
        self.stress_proxy = stress_proxy
        self.routes = []
        self.accepted_transports = set()
        self.stopping = False
        self.profile = link_profile(links, uniform_ms)
        authorities = self.committee['authorities']
        targets = [authorities[name]['primary']['primary_to_primary'] for name in names]
        super().__init__(targets, 0, self.profile['matrix_ms'], egress_mbps)

    async def _start(self):
        for source in range(len(self.names)):
            routed = copy.deepcopy(self.committee)
            for dest, name in enumerate(self.names):
                if source == dest or (dest in self.inactive and not self.stress_proxy):
                    continue
                for group in endpoints(routed['authorities'][name]):
                    for field, addr in group.items():
                        backend = address_tuple(addr)
                        async def accept(reader, writer, dest=dest, backend=backend, source=source):
                            if self.stopping:
                                writer.transport.abort()
                                return
                            self.accepted_transports.add(writer.transport)
                            try:
                                await self._connection(dest, backend, reader, writer, source)
                            finally:
                                self.accepted_transports.discard(writer.transport)
                        server = await asyncio.start_server(accept, '127.0.0.1', 0)
                        self.servers.append(server)
                        group[field] = f'127.0.0.1:{server.sockets[0].getsockname()[1]}'
            self.routes.append(routed)

    async def _close(self):
        self.stopping = True
        for server in self.servers:
            server.close()
        # Python 3.13 waits for accepted clients as well as the listening socket.
        # Finish or cancel pending backend connects before waiting on those listeners.
        if self.connections:
            _, pending = await asyncio.wait(tuple(self.connections), timeout=1)
            for transport in list(self.accepted_transports):
                transport.abort()
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=4)
        await asyncio.wait_for(asyncio.gather(*(s.wait_closed() for s in self.servers)), timeout=3)
        if self.connections or self.accepted_transports or any(not r['closed'] for r in self.records):
            raise RuntimeError('Autobahn proxy retained open connections after teardown')

    def report(self):
        report = super().report()
        report.pop('backend_addresses')
        report.pop('proxy_addresses')
        report.pop('proxy_addresses_by_source')
        report.update(backend_committee='committee.json',
                      committees_by_source=[f'replay-{i}/committee.json' for i in range(len(self.names))])
        return report

    def write_roles(self, correct, profile):
        checksums = []
        for i, routed in enumerate(self.routes):
            local = self.root/f'replay-{i}'
            local.mkdir(mode=0o700)
            # The common verifier consumes the canonical committee and per-replica evidence.
            # Each native factory verifies its own routed committee file before starting.
            committee_file = local/'committee.json'
            committee_file.write_text(json.dumps(routed, indent=2)+'\n')
            sha = hashlib.sha256(committee_file.read_bytes()).hexdigest()
            checksums.append(sha)
            (local/'keys').mkdir(mode=0o700)
            (local/'keys'/f'key-{i}.json').symlink_to(self.root/'keys'/f'key-{i}.json')
            (local/'parameters.json').symlink_to(self.root/'parameters.json')
            for subdir in (f'observer-{i}', f'store-{i}-primary', f'store-{i}-worker-0'):
                (self.root/subdir).mkdir(mode=0o700,exist_ok=True)
                (local/subdir).symlink_to(self.root/subdir,target_is_directory=True)
            for role in ('primary','worker'):
                config = {'schema':'autobahn-roles-v1','profile':profile,'directory':str(local),
                          'nodes':len(self.names),'correct':correct,'role':role,'committee_sha256':sha}
                (local/f'{role}-config.json').write_text(json.dumps(config, indent=2)+'\n')
        return {**self.profile, 'native_to_physical':list(PLACEMENT), 'egress_mbps_per_replica':self.egress_mbps,'silent_ids':sorted(self.inactive),
                'silent_destinations':('proxy_backend_retry' if self.stress_proxy else 'reserved_unserved') if self.inactive else None,
                'silent_transport_scope':('proxy accepts and attempts backend connection for up to five seconds'
                    if self.stress_proxy else 'original destination ports stay bound without listen; connection error and timing are OS-dependent') if self.inactive else None,
                'routed_committee_sha256_by_replica':checksums}
