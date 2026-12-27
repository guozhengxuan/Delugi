"""One simultaneous, bounded throughput check on the leased WireGuard mesh.

Run from the campaign controller before starting any protocol.  A worker runs
in the foreground of each authenticated connection and leaves no remote files.
Count bytes at the receiving TCP socket.  A local send or an interface's
advertised speed cannot establish that a peer received the bytes.

The provider cap includes encapsulation, ACKs, retransmissions and host traffic.
Here we measure useful TCP bytes in the tunnel.  The payload budget below is
therefore NOT an upper bound on the billable traffic.

On a mixed private/public mesh, exercise every local stream using 1% of each
sender's existing budget. Only cross-region deliveries qualify public bandwidth.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import re
import signal
import socket
import struct
import sys
import time
import uuid


KIND = "delugi-wan-bandwidth-v1"
_DEFAULTS = {"port": 19661, "warmup_s": 2, "measure_s": 5, "minimum_percent": 80}
_PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_SETUP_S = 30
_LEAD_S = 2
_DRAIN_S = 8
_MAX_CLOCK_MS = 500
_BLOCK = bytes(64 * 1024)


def settings(options=None):
    if options is None:
        options = {}
    if not isinstance(options, dict) or set(options) - set(_DEFAULTS) - {"diagnostic_only"}:
        raise ValueError("unknown WAN bandwidth option")
    diagnostic = options.get("diagnostic_only", False)
    if type(diagnostic) is not bool or (diagnostic and "minimum_percent" in options):
        raise ValueError("diagnostic_only must be boolean and cannot enable a minimum rate")
    config = {**_DEFAULTS, **options}
    if diagnostic:
        del config["minimum_percent"]
    else:
        config.pop("diagnostic_only", None)
    for key, low, high in (("port", 1024, 65535), ("warmup_s", 1, 10),
                           ("measure_s", 1, 30), ("minimum_percent", 1, 100)):
        if key == "minimum_percent" and diagnostic:
            continue
        if type(config[key]) is not int or not low <= config[key] <= high:
            raise ValueError(f"bandwidth {key} must be an integer in [{low}, {high}]")
    return config


def maximum_payload_bytes(nodes, target_mbps, options=None):
    """Fleet-wide ceiling on submitted test payload including warmup."""
    cfg = settings(options)
    if type(nodes) is not int or not 4 <= nodes <= 50:
        raise ValueError("expected 4..50 validators")
    if type(target_mbps) is not int or not 1 <= target_mbps <= 1000:
        raise ValueError("integer WAN bandwidth target in 1..1000 Mbps required")
    return nodes * target_mbps * 125000 * (cfg["measure_s"] + cfg["warmup_s"])


def timeout_s(options=None):
    cfg = settings(options)
    # Includes the remote setup deadline, test, drain and SSH overhead.
    return _SETUP_S + _LEAD_S + cfg["warmup_s"] + cfg["measure_s"] + _DRAIN_S + 20


def _streams(n):
    # Spread small committees over several flows to accommodate WAN BDP.
    return max(1, (16 + n - 2) // (n - 1))


def _mixed_regions(regions, n):
    if (type(regions) is not list or len(regions) != n
            or any(not isinstance(r, str) or not r.strip() for r in regions)):
        raise ValueError("one region per validator required for private routing")
    return 1 < len(set(regions)) < n


def _allowances(n, replica, budget, regions):
    """Byte caps in mesh stream order, with each direction priced at its source."""
    streams = _streams(n)
    if regions is None:
        count = streams * (n - 1)
        return [budget // count] * count, [budget // count] * count
    if not _mixed_regions(regions, n):
        raise ValueError("split probe requires both private and public paths")

    local = [regions.count(r) - 1 for r in regions]

    def share(src, dst):
        local_budget = budget // 100 if local[src] else 0
        if regions[src] == regions[dst]:
            return local_budget // (streams * local[src])
        return (budget - local_budget) // (streams * (n - 1 - local[src]))

    peers = [p for p in range(n) if p != replica for _ in range(streams)]
    return [share(replica, p) for p in peers], [share(p, replica) for p in peers]


def _private(address):
    ip = ipaddress.IPv4Address(address)
    if str(ip) != address or not any(ip in block for block in _PRIVATE):
        raise ValueError("bandwidth test requires private overlay addresses")


def _addresses(hosts, port):
    if (any(type(h["replica"]) is not int for h in hosts)
            or [h["replica"] for h in hosts] != list(range(len(hosts)))):
        raise ValueError("distinct contiguous validator IDs required")
    ips = []
    for host in hosts:
        address, consensus = host["advertised"].rsplit(":", 1)
        _private(address)
        if int(consensus) == port or host.get("control_port") == port:
            raise ValueError("bandwidth test requires a separate TCP port")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", host["network_interface"]):
            raise ValueError("explicit overlay interface required")
        ips.append(address)
    if len(set(ips)) != len(ips) or len({h["ssh"] for h in hosts}) != len(hosts):
        raise ValueError("one distinct overlay endpoint and host per validator required")
    return ips


def _socket(interface):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Fail closed if the overlay is absent, even with a default route.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


async def _mesh(ip, peers, interface, port, nonce, writers):
    """Open every directed stream. Exchange readiness before scheduling any traffic."""
    loop = asyncio.get_running_loop()
    per_peer = _streams(len(peers) + 1)
    pending = {p: asyncio.Queue(per_peer) for p in peers}
    slots = {p: per_peer for p in peers}

    def accept(reader, writer):
        peer = writer.get_extra_info("peername")[0]
        if not slots.get(peer):
            writer.transport.abort()
            return
        slots[peer] -= 1
        writers.append(writer)
        pending[peer].put_nowait((reader, writer))

    async def dial(peer):
        while True:
            sock = _socket(interface)
            try:
                sock.bind((ip, 0))
                await loop.sock_connect(sock, (peer, port))
                reader, writer = await asyncio.open_connection(sock=sock)
            except ConnectionRefusedError:
                sock.close()
                await asyncio.sleep(0.25)
                continue
            except BaseException:
                sock.close()
                raise
            writers.append(writer)
            return reader, writer

    async def incoming(peer):
        reader, writer = await pending[peer].get()
        if await reader.readexactly(len(nonce)) != nonce:
            raise ValueError("peer belongs to a different test")
        # The sender timestamps readiness on the established TCP stream.
        # The signed differences in both directions bound clock skew.
        sent, = struct.unpack("!Q", await reader.readexactly(8))
        delta = time.time_ns() - sent
        if abs(delta) > _MAX_CLOCK_MS * 1_000_000:
            raise ValueError("excessive clock skew or handshake delay")
        return (reader, writer), delta

    sock = _socket(interface)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((ip, port))
        server = await asyncio.start_server(accept, sock=sock)
    except BaseException:
        sock.close()
        raise
    routes = [peer for peer in peers for _ in range(per_peer)]
    try:
        receivers = asyncio.gather(*(incoming(peer) for peer in routes))
        try:
            outgoing = await asyncio.gather(*(dial(peer) for peer in routes))
            marker = nonce + struct.pack("!Q", time.time_ns())
            for _, writer in outgoing:
                writer.write(marker)
            arrivals = await receivers
        finally:
            receivers.cancel()
            await asyncio.gather(receivers, return_exceptions=True)
    finally:
        # Stop accepting. Server.wait_closed() on recent Python releases would
        # also wait for the streams we still need for the measurement.
        server.close()
    return routes, outgoing, [r for r, _ in arrivals], max(abs(d) for _, d in arrivals)


async def _start(ip, leader, routes, outgoing, readers):
    # Every sender has a live connection to every other member before GO.
    if ip == leader:
        epoch = time.time_ns() + _LEAD_S * 1_000_000_000
        for _, writer in outgoing:
            writer.write(struct.pack("!Q", epoch))
    else:
        messages = await asyncio.gather(*(r.readexactly(8) for p, (r, _) in zip(routes, readers) if p == leader))
        if len(set(messages)) != 1:
            raise ValueError("different test start times")
        epoch, = struct.unpack("!Q", messages[0])
    delay = (epoch - time.time_ns()) / 1e9
    if not 0.25 < delay <= _LEAD_S + _MAX_CLOCK_MS / 1000:
        raise ValueError("missed simultaneous WAN test start")
    return epoch, asyncio.get_running_loop().time() + delay


def _clock_error_ns():
    """Read the Linux x86-64 NTP error estimate. Modes=0 never adjusts time."""
    import ctypes
    import platform
    if sys.platform != "linux" or platform.machine() != "x86_64" or ctypes.sizeof(ctypes.c_long) != 8:
        return None

    class Timex(ctypes.Structure):
        # linux/timex.h. Only read the prefix, reserving the remaining ABI fields.
        _fields_ = [("modes", ctypes.c_uint), ("offset", ctypes.c_long),
                    ("frequency", ctypes.c_long), ("maxerror_us", ctypes.c_long),
                    ("esterror_us", ctypes.c_long), ("status", ctypes.c_int),
                    ("remaining", ctypes.c_byte * 256)]
    value = Timex()
    try:
        state = ctypes.CDLL(None).adjtimex(ctypes.byref(value))
    except (AttributeError, OSError):
        return None
    if state != 0 or value.status & 0x40 or value.maxerror_us <= 0:  # STA_UNSYNC
        return None
    return value.maxerror_us * 1000


async def _latency(outgoing, readers):
    """Timestamp each established stream once before load, including userspace delays."""
    async def echo(reader, writer):
        writer.write(b"\x01")  # Exclude time waiting for this peer to enter the barrier.
        await reader.readexactly(1)
        writer.write(struct.pack("!Q", time.time_ns()))
        await writer.drain()

    async def probe(reader, writer):
        await reader.readexactly(1)
        start = time.monotonic_ns()
        sent = time.time_ns()
        writer.write(b"\x02")
        arrival, = struct.unpack("!Q", await reader.readexactly(8))
        return {"rtt_ns": time.monotonic_ns() - start, "arrival_minus_send_ns": arrival - sent}

    before = _clock_error_ns()
    samples = await asyncio.gather(*(echo(*pair) for pair in readers), *(probe(*pair) for pair in outgoing))
    after = _clock_error_ns()
    return {"clock_maxerror_ns": max(before, after) if before and after else None,
            "outgoing_timing": samples[len(readers):]}


async def _transfer(start, routes, outgoing, readers, cfg, send_limits, receive_limits):
    clock = asyncio.get_running_loop().time
    begin = start + cfg["warmup_s"]
    end = begin + cfg["measure_s"]
    sent = [0] * len(routes)
    received = [0] * len(routes)
    windows = [[0] * cfg["measure_s"] for _ in routes]

    async def send(i, reader, writer):
        # Independent per-stream allowance prevents an uncongested local path
        # consuming the whole budget while a remote stream is blocked.
        share = send_limits[i]
        await asyncio.sleep(max(0, start - clock()))
        while (now := clock()) < end and sent[i] < share:
            due = min(share, int(share * (now - start + 0.01) / (end - start)))
            size = min(len(_BLOCK), due - sent[i])
            if size > 0:
                writer.write(_BLOCK[:size])
                sent[i] += size
                await writer.drain()
            await asyncio.sleep(0.01 if sent[i] == due else 0)
        writer.write_eof()
        # Keep the transport alive until even a slow receiver has drained.
        if await reader.readexactly(1) != b"\x01":
            raise ValueError("missing bandwidth test completion")

    async def receive(i, reader, writer):
        while chunk := await reader.read(len(_BLOCK)):
            arrival = clock()
            received[i] += len(chunk)
            if received[i] > receive_limits[i]:
                raise ValueError("excess peer payload")
            if begin <= arrival < end:
                windows[i][int(arrival - begin)] += len(chunk)
        writer.write(b"\x01")
        await writer.drain()

    await asyncio.gather(*(send(i, *pair) for i, pair in enumerate(outgoing)),
                         *(receive(i, *pair) for i, pair in enumerate(readers)))
    await asyncio.sleep(max(0, end - clock()))
    return sent, received, windows


async def _worker(request):
    cfg = settings(request["options"])
    ips, replica = request["ips"], request["replica"]
    budget = maximum_payload_bytes(len(ips), request["target_mbps"], cfg) // len(ips)
    for address in ips:
        _private(address)
    if (type(replica) is not int or not 0 <= replica < len(ips)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", request["interface"])):
        raise ValueError("invalid local placement")
    ip = ips[replica]
    nonce = bytes.fromhex(request["nonce"])
    if len(nonce) != 16 or len(set(ips)) != len(ips):
        raise ValueError("invalid probe membership")
    regions = request.get("regions")
    limits = _allowances(len(ips), replica, budget, regions)
    writers = []
    try:
        peers = [p for p in ips if p != ip]
        mesh = _mesh(ip, peers, request["interface"], cfg["port"], nonce, writers)
        routes, outgoing, readers, skew = await asyncio.wait_for(mesh, _SETUP_S)
        timing = {}
        if request.get("measure_latency"):
            timing = await asyncio.wait_for(_latency(outgoing, readers), _LEAD_S)
        epoch, start = await asyncio.wait_for(_start(ip, ips[0], routes, outgoing, readers), _LEAD_S)
        duration = cfg["warmup_s"] + cfg["measure_s"]
        sent, received, windows = await asyncio.wait_for(
            _transfer(start, routes, outgoing, readers, cfg, *limits), _LEAD_S + duration + _DRAIN_S)
        return {**({"regions": regions} if regions is not None else {}), **timing,
                "replica": replica, "nonce": request["nonce"], "start_unix_ns": epoch,
                "max_abs_handshake_delta_ns": skew, "sent_bytes": sent,
                "received_bytes": received, "received_window_bytes_by_second": windows}
    finally:
        for writer in writers:
            writer.transport.abort()


def _evaluate(results, n, target, cfg, nonce, regions=None):
    """Reconcile all directed bytes. Compute both rates from receiver observations."""
    errors, valid, hosts = [], {}, []
    budget = maximum_payload_bytes(n, target, cfg)
    count = (n - 1) * _streams(n)
    seconds = cfg["measure_s"]
    if len(results) != n:
        return hosts, ["incomplete bandwidth reports"]
    for i, row in enumerate(results):
        if not isinstance(row, dict) or "error" in row:
            errors.append(f"replica {i} failed to complete bandwidth test")
            continue
        try:
            sent, received, windows = row["sent_bytes"], row["received_bytes"], row["received_window_bytes_by_second"]
            tx_limits, rx_limits = _allowances(n, i, budget // n, regions)
            if (row["nonce"] != nonce or type(row["replica"]) is not int or row["replica"] != i
                    or row.get("regions") != regions
                    or type(row["start_unix_ns"]) is not int or row["start_unix_ns"] <= 0
                    or type(row["max_abs_handshake_delta_ns"]) is not int
                    or not 0 <= row["max_abs_handshake_delta_ns"] <= _MAX_CLOCK_MS * 1_000_000
                    or any(type(values) is not list or len(values) != count for values in (sent, received, windows))
                    or any(type(x) is not int or not 0 <= x <= limit
                           for x, limit in zip(sent + received, tx_limits + rx_limits))
                    or any(type(window) is not list or len(window) != seconds
                           or any(type(x) is not int or x < 0 for x in window)
                           or sum(window) > total for window, total in zip(windows, received))):
                raise ValueError
            valid[i] = row
        except (TypeError, KeyError, ValueError):
            errors.append(f"invalid measurement from replica {i}")
    if len(valid) != n:
        return hosts, errors or ["incomplete bandwidth reports"]
    if len({r["start_unix_ns"] for r in results}) != 1:
        errors.append("inconsistent start time")
    outbound = [[0] * seconds for _ in results]
    inbound = [[0] * seconds for _ in results]
    private_out = [[0] * seconds for _ in results]
    private_in = [[0] * seconds for _ in results]
    streams = _streams(n)
    for src in range(n):
        for dst in range(n):
            if src == dst:
                continue
            a = (dst - int(dst > src)) * streams
            b = (src - int(src > dst)) * streams
            tx = results[src]["sent_bytes"][a:a + streams]
            rx = results[dst]["received_bytes"][b:b + streams]
            measurements = results[dst]["received_window_bytes_by_second"][b:b + streams]
            if sorted(tx) != sorted(rx):
                errors.append(f"unreconciled payload {src} to {dst}")
            if any(not sum(series) for series in measurements):
                errors.append(f"missing measured payload {src} to {dst}")
            private = regions is not None and regions[src] == regions[dst]
            incoming = private_in if private else inbound
            outgoing = private_out if private else outbound
            for series in measurements:
                for second, size in enumerate(series):
                    incoming[dst][second] += size
                    outgoing[src][second] += size
    for i in range(n):
        summary = {"replica": i, "submitted_bytes_including_warmup": sum(results[i]["sent_bytes"]),
                   "received_bytes_including_drain": sum(results[i]["received_bytes"])}
        for direction, counts in (("out", outbound[i]), ("in", inbound[i])):
            rate = sum(counts) / (125000 * seconds)
            summary[direction + "_payload_mbps"] = rate
            summary[direction + "_payload_bytes"] = sum(counts)
            summary[direction + "_payload_bytes_by_second"] = counts
            # Diagnostics still require every directed stream and reconciled bytes.
            # Preserve slow or idle seconds in the evidence without gating on rate.
            if not cfg.get("diagnostic_only") and (0 in counts or rate * 100 < target * cfg["minimum_percent"]):
                errors.append(f"replica {i} {direction} payload below threshold or stalled")
        if regions is not None:
            for direction, counts in (("private_out", private_out[i]), ("private_in", private_in[i])):
                summary[direction + "_payload_mbps"] = sum(counts) / (125000 * seconds)
                summary[direction + "_payload_bytes"] = sum(counts)
                summary[direction + "_payload_bytes_by_second"] = counts
        hosts.append(summary)
    return hosts, errors


def verify_pass(report):
    """Recompute a positive verdict from the saved workers, including on offline export."""
    n, target, cfg = report["nodes"], report["target_mbps"], settings(report["options"])
    rows, nonce = report.get("workers"), report.get("nonce")
    if (report.get("kind") != KIND or report.get("schema") != 1
            or type(rows) is not list or len(rows) != n
            or not isinstance(nonce, str) or not re.fullmatch("[0-9a-f]{32}", nonce)):
        raise ValueError("incomplete bandwidth qualification evidence")
    regions = report.get("regions")
    hosts, errors = _evaluate(rows, n, target, cfg, nonce, regions)
    streams = n * (n - 1) * _streams(n)
    if (errors or report.get("passed") is not True or report.get("errors") != []
            or report.get("hosts") != hosts or report.get("measured_streams") != streams
            or report.get("required_streams") != streams
            or report.get("streams_per_directed_pair") != _streams(n)
            or report.get("maximum_payload_bytes") != maximum_payload_bytes(n, target, cfg)
            or report.get("measured_payload_bytes") != sum(h["in_payload_bytes"] for h in hosts)
            or report.get("measured_private_payload_bytes") !=
               (sum(h["private_in_payload_bytes"] for h in hosts) if regions is not None else None)
            or report.get("received_payload_bytes_including_warmup_and_drain") !=
               sum(h["received_bytes_including_drain"] for h in hosts)):
        raise ValueError("bandwidth qualification failed independent byte reconciliation")


def qualify(hosts, target_mbps, *, options=None, connection_factory=None, private_intra_region=False,
            measure_latency=False):
    """Caller must persist the report and stop the campaign unless passed is true."""
    if connection_factory is None:
        from deployment_prepare import Connection
        connection_factory = Connection
    cfg = settings(options)
    budget = maximum_payload_bytes(len(hosts), target_mbps, cfg)
    hosts = sorted(hosts, key=lambda h: h["replica"])
    addresses = _addresses(hosts, cfg["port"])
    if type(private_intra_region) is not bool:
        raise ValueError("private routing must be an explicit boolean")
    placement = [h.get("region") for h in hosts]
    split = private_intra_region and _mixed_regions(placement, len(hosts))
    regions = placement if split else None
    nonce = uuid.uuid4().hex
    source = Path(__file__).read_text()
    started = time.time_ns()

    def run(host):
        request = {"options": cfg, "target_mbps": target_mbps, "nonce": nonce, "ips": addresses,
                   "interface": host["network_interface"], "replica": host["replica"]}
        if split:
            request["regions"] = regions
        if measure_latency:
            request["measure_latency"] = True
        try:
            connection = connection_factory(host)
            reply = connection.command([connection.python(), "-I", "-B", "-c", source],
                                       input=json.dumps(request), text=True,
                                       capture_output=True, timeout=timeout_s(cfg))
            return json.loads(reply.stdout)
        except Exception as error:
            # Avoid retaining SSH arguments or credentials in the campaign record.
            return {"replica": host["replica"], "error": type(error).__name__}

    with ThreadPoolExecutor(max_workers=len(hosts)) as pool:
        rows = list(pool.map(run, hosts))
    summaries, errors = _evaluate(rows, len(hosts), target_mbps, cfg, nonce, regions)
    measured = received = covered = None
    if summaries:
        measured = sum(s["in_payload_bytes"] for s in summaries)
        received = sum(s["received_bytes_including_drain"] for s in summaries)
        covered = sum(sum(values) > 0 for row in rows for values in row["received_window_bytes_by_second"])
    scope = "Receiver TCP payload on the overlay. Public cap includes host and tunnel overhead."
    extra = {}
    if split:
        scope = ("Cross-region receiver TCP payload qualifies the public path. Private paths "
                 "share 1% of each sender's allowance where present and are reported separately.")
        extra = {"regions": regions, "measured_private_payload_bytes":
                 sum(s["private_in_payload_bytes"] for s in summaries) if summaries else None}
    return {"kind": KIND, "schema": 1, "nodes": len(hosts), "nonce": nonce, "options": cfg,
            "started_unix_ns": started, "completed_unix_ns": time.time_ns(),
            "target_mbps": target_mbps, "maximum_payload_bytes": budget,
            "measured_payload_bytes": measured, "received_payload_bytes_including_warmup_and_drain": received,
            "required_streams": len(hosts) * (len(hosts) - 1) * _streams(len(hosts)),
            "measured_streams": covered,
            "scope": scope, **extra,
            "streams_per_directed_pair": _streams(len(hosts)),
            "stream_order": "Ascending peer replica ID excluding self; streams grouped by peer.",
            "hosts": summaries, "workers": rows, "passed": not errors, "errors": errors}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    signal.alarm(timeout_s(request["options"]) - 10)
    try:
        result = asyncio.run(_worker(request))
    except Exception as exc:
        result = {"replica": request["replica"], "error": type(exc).__name__}
        if isinstance(exc, ValueError):
            result["reason"] = str(exc)
        if isinstance(exc, OSError):
            result["errno"] = exc.errno
    print(json.dumps(result))
