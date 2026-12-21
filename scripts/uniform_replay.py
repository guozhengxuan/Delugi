"""Local, source-specific TCP replay with one serialization clock per sender."""
import asyncio
import errno
import hashlib
import json
import math
import os
from pathlib import Path

import run_tcp_delay as delay


def add_arguments(parser):
    parser.add_argument("--uniform-delay-ms", type=float, help="One-way delay on remote replica TCP streams")
    parser.add_argument("--uniform-egress-mbps", type=float, help="Aggregate remote egress per sender across roles")


def enabled(delay_ms, egress_mbps):
    if delay_ms is None and egress_mbps is None:
        return False
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v)
           for v in (delay_ms, egress_mbps)) or not 0 <= delay_ms <= 1000 or egress_mbps <= 0:
        raise ValueError("uniform replay needs both a finite 0..1000 ms delay and a positive finite egress Mbps")
    if os.environ.get("DELUGI_SHAPER_CONTROL") or os.environ.get("DELUGI_NETWORK_DELAY_MS"):
        raise ValueError("uniform replay cannot be combined with host shaping")
    return True


def matrix(nodes, delay_ms):
    return delay.validate_delay_matrix(
        [[0 if i == j else delay_ms for j in range(nodes)] for i in range(nodes)], nodes)


class _Routes(delay.DelayProxy):
    """A private address book for each process. Local role calls bypass shaping."""

    def __init__(self, roles, delay_ms, egress_mbps, exclude, *, delays=None):
        if not enabled(delay_ms, egress_mbps):
            raise ValueError("uniform delay and egress required")
        if len(roles) < 2 or not roles[0] or any(len(row) != len(roles[0]) for row in roles):
            raise ValueError("need a nonempty, equal number of TCP roles per replica")
        self.roles = [list(row) for row in roles]
        endpoints = [delay.address_tuple(addr) for row in self.roles for addr in row]
        self.reserved = set(endpoints)
        if len(self.reserved) != len(endpoints):
            raise ValueError("distinct role addresses required")
        self.reserved.update(delay.address_tuple(addr) for addr in exclude)
        self.routes, self.accepted, self.stopping = [], set(), False
        if delays is None:
            delays = matrix(len(roles), delay_ms)
            self.listener_ports = None
        else:
            # A 50-member, six-role replay needs 14,700 listeners in addition
            # to both sides of the actual streams. Leave the ephemeral ports
            # free for clients on macOS. Bind only on loopback, without reuse.
            self.listener_ports = iter(range(16000, 49000))
        super().__init__([row[0] for row in self.roles], 0, delays, egress_mbps)

    async def _route(self, source, dest, target):
        async def accept(reader, writer):
            if self.stopping:
                writer.transport.abort()
                return
            self.accepted.add(writer.transport)
            try:
                await self._connection(dest, target, reader, writer, source)
            finally:
                self.accepted.discard(writer.transport)

        # The native processes may not yet have bound their assigned ports.
        if self.listener_ports is not None:
            for port in self.listener_ports:
                if ("127.0.0.1", port) in self.reserved:
                    continue
                try:
                    server = await asyncio.start_server(accept, "127.0.0.1", port, reuse_address=False)
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
                self.servers.append(server)
                return f"127.0.0.1:{port}"
            raise RuntimeError("insufficient loopback ports for matrix replay")
        for _ in range(10):
            server = await asyncio.start_server(accept, "127.0.0.1", 0)
            endpoint = server.sockets[0].getsockname()
            if endpoint not in self.reserved:
                self.servers.append(server)
                return f"127.0.0.1:{endpoint[1]}"
            server.close()
            await server.wait_closed()
        raise RuntimeError("unable to allocate nonoverlapping loopback proxy ports")

    async def _start(self):
        for source in range(len(self.roles)):
            routed = []
            for dest, row in enumerate(self.roles):
                routed.append(list(row) if source == dest else [
                    await self._route(source, dest, delay.address_tuple(addr)) for addr in row])
            self.routes.append(routed)
            self.addresses_by_source.append([row[0] for row in routed])
        self.addresses = self.addresses_by_source[0]

    async def _close(self):
        # Python 3.13 waits for accepted clients in server.wait_closed(). In
        # particular, a connection to an absent leader can still be retrying.
        self.stopping = True
        for server in self.servers:
            server.close()
        if self.connections:
            _, pending = await asyncio.wait(tuple(self.connections), timeout=1)
            for transport in list(self.accepted):
                transport.abort()
            for task in pending:
                task.cancel()
            await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=4)
        await asyncio.wait_for(asyncio.gather(*(s.wait_closed() for s in self.servers)), timeout=3)
        if self.connections or self.accepted:
            raise RuntimeError("uniform replay retained connections after teardown")

    def report(self):
        return {**super().report(), "role_backends": self.roles, "role_routes_by_source": self.routes}


def start_roles(roles, delay_ms, egress_mbps, *, exclude=()):
    return _Routes(roles, delay_ms, egress_mbps, exclude).start()


def start_matrix_roles(roles, delays, egress_mbps, *, exclude=()):
    """Use an explicit one-way matrix with the same peer and traffic checks."""
    delays = delay.validate_delay_matrix(delays, len(roles))
    return _Routes(roles, 0, egress_mbps, exclude, delays=delays).start()


def start(targets, delay_ms, egress_mbps, *, exclude=()):
    return start_roles([[target] for target in targets], delay_ms, egress_mbps, exclude=exclude)


def validate(report, active):
    delays = report["delay_matrix_ms"]
    nodes = len(delays)
    delay.validate_delay_matrix(delays, nodes)
    if not math.isfinite(report["source_egress_mbps"]) or report["source_egress_mbps"] <= 0:
        raise ValueError("invalid proxy sender bandwidth")
    active = sorted(active)
    if len(set(active)) != len(active) or len(active) < 2 or active[0] < 0 or active[-1] >= nodes:
        raise ValueError("invalid active replica set")
    if not report["thread_stopped"] or any(not c["closed"] for c in report["connections"]):
        raise ValueError("incomplete proxy teardown")
    if "role_backends" in report:
        roles, routes = report["role_backends"], report["role_routes_by_source"]
        if len(roles) != nodes or len(routes) != nodes:
            raise ValueError("proxy committee size mismatch")
        assigned = {addr for row in roles for addr in row}
        for i, book in enumerate(routes):
            for j, (row, backend) in enumerate(zip(book, roles, strict=True)):
                if i == j:
                    if row != backend:
                        raise ValueError("proxy changed a local listener")
                elif len(row) != len(backend) or len(set(row)) != len(row) or assigned.intersection(row):
                    raise ValueError("missing, reused or direct remote proxy address")
                else:
                    assigned.update(row)
    expected = {(i, j) for i in active for j in active if i != j}
    observed = {}
    early_us = 0
    min_us, sum_us, chunks = math.inf, 0, 0
    for conn in report["connections"]:
        src, dst = conn["source_replica"], conn["destination_replica"]
        for leg, i, j in (("client_to_replica", src, dst), ("replica_to_client", dst, src)):
            counters = conn[leg]
            if (i, j) not in expected or not counters["forwarded_bytes"]:
                continue
            minimum = counters["forward_delay_min_us"]
            if (counters["forwarded_bytes"] <= 0 or counters["forwarded_chunks"] <= 0
                    or not math.isfinite(minimum) or conn["requested_delay_ms"][leg] != delays[i][j]):
                raise ValueError("invalid observed stream delay")
            early_us = max(early_us, 1000 * delays[i][j] - minimum)
            observed[i, j] = observed.get((i, j), 0) + counters["forwarded_bytes"]
            min_us = min(min_us, minimum)
            sum_us += counters["forward_delay_sum_us"]
            chunks += counters["forwarded_chunks"]
    if expected != observed.keys():
        raise ValueError(f"unobserved active directed TCP paths: {sorted(expected - observed.keys())}")
    if early_us > 2:  # Same allowance for asyncio clock granularity as the December replay.
        raise ValueError(f"forwarded {early_us:g} us before the configured delay")
    if any(report["source_serialized_bytes"][i] < sum(observed[i, j] for j in active if j != i)
           for i in active):
        raise ValueError("forwarded bytes exceed sender serialization counters")
    if chunks <= 0 or not math.isfinite(sum_us):
        raise ValueError("invalid proxy forward delay totals")
    return {"active": active, "active_directed_paths": len(observed), "max_early_forward_us": early_us,
            "forwarded_bytes": sum(observed.values()), "forwarded_chunks": chunks,
            "min_forward_delay_us": min_us, "mean_forward_delay_us": sum_us / chunks,
            "delay_matrix_ms": delays, "source_egress_mbps": report["source_egress_mbps"]}


def finish(proxy, output, active):
    proxy.close()
    report = proxy.report()
    path = Path(output) / "proxy.json"
    path.write_text(json.dumps(report, allow_nan=False, separators=(",", ":")) + "\n")
    result = validate(report, active)
    result["sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in (path, Path(__file__), Path(delay.__file__))}
    return result
