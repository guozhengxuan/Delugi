"""Partition the local Figure 4 proxy without splitting any sender's egress cap."""
import asyncio
import multiprocessing as mp
import run_tcp_delay as delay


class Clock:
    """Forward and reverse streams in different workers share a serialization clock."""
    def __init__(self, ctx, mbps):
        self.bps = delay.EgressLink(mbps).bytes_per_second
        self.state = ctx.Array("d", [0, 0])

    @property
    def bytes(self):
        return int(self.state[1])

    def schedule(self, arrival, size):
        with self.state.get_lock():
            data = self.state.get_obj()
            data[0] = max(data[0], arrival) + size / self.bps
            data[1] += size
            return data[0]


class Partition(delay.DelayProxy):
    async def _start(self):
        for source in self.sources:
            addresses = []
            for replica, target in enumerate(self.targets):
                async def accept(reader, writer, replica=replica, target=target, source=source):
                    await self._connection(replica, target, reader, writer, source)
                server = await asyncio.start_server(accept, "127.0.0.1", 0)
                self.servers.append(server)
                addresses.append("127.0.0.1:" + str(server.sockets[0].getsockname()[1]))
            self.addresses_by_source.append(addresses)


def _worker(pipe, addresses, matrix, mbps, clocks, sources):
    proxy = Partition(addresses, 0, matrix, mbps)
    proxy.egress, proxy.sources = clocks, sources
    try:
        proxy.start()
        pipe.send(dict(zip(sources, proxy.addresses_by_source, strict=True)))
        while pipe.recv() == "snapshot":
            pipe.send(list(proxy.records))
        proxy.close()
        pipe.send(proxy.report()["connections"])
    finally:
        proxy.close()
        pipe.close()


class LocalProxy:
    def __init__(self, addresses, matrix, mbps, workers):
        self.ctx = mp.get_context("spawn")
        self.targets = addresses
        self.matrix, self.mbps, self.workers = matrix, mbps, workers
        self.egress = [Clock(self.ctx, mbps) for _ in addresses]
        self.addresses_by_source = [None] * len(addresses)
        self.children = []
        self.closed = False
        self.final = []

    def start(self):
        try:
            for i in range(self.workers):
                sources = list(range(i, len(self.targets), self.workers))
                parent, child = self.ctx.Pipe()
                process = self.ctx.Process(target=_worker,
                    args=(child, self.targets, self.matrix, self.mbps, self.egress, sources))
                process.start()
                child.close()
                self.children.append((parent, process))
            for pipe, _ in self.children:
                if not pipe.poll(30):
                    raise TimeoutError("delay worker startup")
                for source, row in pipe.recv().items():
                    self.addresses_by_source[source] = row
            if None in self.addresses_by_source:
                raise RuntimeError("missing local source routes")
            return self
        except BaseException:
            self._join()
            raise

    def _read(self, command):
        rows = []
        for pipe, _ in self.children:
            pipe.send(command)
        for pipe, _ in self.children:
            if not pipe.poll(20):
                raise TimeoutError(f"local delay worker failed {command}")
            rows.extend(pipe.recv())
        return rows

    @property
    def records(self):
        return self.final if self.closed else self._read("snapshot")

    def _join(self):
        for pipe, proc in self.children:
            pipe.close()
            proc.join(3)
            if proc.is_alive():
                proc.terminate()
                proc.join(3)

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.final = self._read("close")
            finally:
                self._join()
            if any(p.exitcode != 0 for _, p in self.children):
                raise RuntimeError("local delay worker exited abnormally")

    def report(self):
        if not self.closed:
            raise RuntimeError("cannot finalize live proxy")
        return dict(delay_matrix_ms=self.matrix, source_egress_mbps=self.mbps, workers=self.workers,
                    source_serialized_bytes=[link.bytes for link in self.egress],
                    proxy_addresses_by_source=self.addresses_by_source,
                    proxy_addresses=self.addresses_by_source[0], backend_addresses=self.targets,
                    thread_stopped=True, connections=self.final, delay_ms_per_direction=None)


def start(addresses, matrix, mbps, workers):
    if workers == 1:
        return delay.DelayProxy(addresses, 0, matrix, mbps).start()
    if (not 1 < workers <= 8 or len(addresses) != 20
            or any(delay.address_tuple(a)[0] != "127.0.0.1" for a in addresses)):
        raise ValueError("sharded replay requires twenty local endpoints")
    return LocalProxy(addresses, matrix, mbps, workers).start()
