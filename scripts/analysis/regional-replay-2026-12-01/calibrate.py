"""Measure each emulated regional RTT and the shared sender budget on loopback."""
import argparse
import asyncio
import json
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from run_tcp_delay import DelayProxy, address_tuple, verify_proxy
from regional_network import network_model


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def timings(address):
    reader, writer = await asyncio.open_connection(*address_tuple(address))
    loop = asyncio.get_running_loop()
    samples = []
    try:
        for _ in range(6):
            start = loop.time()
            writer.write(b"x")
            await writer.drain()
            if await reader.readexactly(1) != b"x":
                raise ValueError("bad echo")
            samples.append((loop.time() - start) * 1000)
    finally:
        writer.close()
        await writer.wait_closed()
    return statistics.median(samples[1:])


async def transfer(address, payload):
    reader, writer = await asyncio.open_connection(*address_tuple(address))
    try:
        writer.write(payload)
        await writer.drain()
        if await reader.readexactly(len(payload)) != payload:
            raise ValueError("calibration stream mismatch")
    finally:
        writer.close()
        await writer.wait_closed()


async def run():
    model = network_model()
    matrix = model["matrix_ms"]
    nodes = range(len(matrix))
    servers = [await asyncio.start_server(echo, "127.0.0.1", 0) for _ in nodes]
    addresses = [f"127.0.0.1:{s.sockets[0].getsockname()[1]}" for s in servers]
    proxy = DelayProxy(addresses, 0, matrix, model["source_egress_mbps"]).start()
    try:
        async def measure(a, b):
            direct = await timings(addresses[b])
            proxied = await timings(proxy.addresses_by_source[a][b])
            expected = matrix[a][b] + matrix[b][a]
            if not expected - 1 <= proxied - direct <= expected + 20:
                raise ValueError(f"RTT outside tolerance on {a} to {b}")
            return {"from": a, "to": b, "direct_median_ms": direct,
                    "shaped_median_ms": proxied, "target_rtt_ms": expected}

        routes = await asyncio.gather(*(measure(a, b) for a in nodes for b in nodes if a != b))
        # Two destinations share the sender. Only the independently budgeted
        # return paths and up to one propagation RTT remain after serialization.
        payload = b"v" * 1_250_000
        loop = asyncio.get_running_loop()
        start = loop.time()
        await asyncio.gather(*(transfer(proxy.addresses_by_source[0][b], payload) for b in (1, 3)))
        elapsed = loop.time() - start
        serialization = 2 * len(payload) * 8 / (model["source_egress_mbps"] * 1e6)
        if not serialization <= elapsed <= serialization + 0.5:
            raise ValueError(f"unexpected two-flow time {elapsed:.4f}s")
    finally:
        # Allow the final FINs to traverse the echo connections before teardown.
        await asyncio.sleep(0.25)
        proxy.close()
        for server in servers:
            server.close()
            await server.wait_closed()
    verify_proxy(proxy.report())
    return {"model": model, "rtt_samples_per_route_after_warmup": 5, "routes": routes,
            "simultaneous_flows_from_source_0": {"destinations": [1, 3], "bytes_each": len(payload),
                                                "serialization_seconds": serialization,
                                                "verified_echo_seconds": elapsed}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(asyncio.run(run()), indent=2) + "\n")
