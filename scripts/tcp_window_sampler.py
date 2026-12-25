"""Read-only Linux TCP_INFO sampling for established benchmark connections.

Both outbound and accepted sockets contribute their local *sending* state.
Use dedicated replica addresses and, where known, pass the benchmark listen
ports. The IP-only scope assumes all non-SSH TCP between those IPs belongs to
the trial. No addresses, ports, socket identities or payloads are emitted.

Samples are instantaneous gauges. A summary weights each observed socket at
each successful tick once. In particular, retrans_out_segments is the number
of segments currently marked retransmitted, not a count of losses over time.
"""
import errno
import ipaddress
import socket
import struct
import time


# Linux UAPI: netlink.h, sock_diag.h, inet_diag.h and tcp.h. Address family
# numbers here are Linux's even when decoding fixtures on another platform.
_IPV4, _IPV6 = 2, 10
_NETLINK_SOCK_DIAG, _SOCK_DIAG_BY_FAMILY = 4, 20
_TCP_ESTABLISHED, _INET_DIAG_INFO = 1, 2
_HEADER = struct.Struct("=IHHII")
_MSG_SIZE = 72
_TCP_INFO = struct.Struct("=8x24I")


def _messages(data):
    """Validate multipart netlink framing, including interrupted dumps."""
    offset = 0
    while offset < len(data):
        if len(data) - offset < _HEADER.size:
            raise OSError("truncated TCP diagnostic header")
        length, kind, flags, seq, _ = _HEADER.unpack_from(data, offset)
        if length < _HEADER.size or offset + length > len(data) or seq != 1:
            raise OSError("invalid TCP diagnostic message")
        if flags & 0x10:  # NLM_F_DUMP_INTR
            raise OSError("incomplete TCP diagnostic dump")
        body = data[offset + _HEADER.size:offset + length]
        offset += (length + 3) & ~3
        if kind in (2, 3):  # NLMSG_ERROR, NLMSG_DONE
            if len(body) < 4 and (body or kind == 2):
                raise OSError("truncated TCP diagnostic status")
            status = struct.unpack_from("=i", body)[0] if body else 0
            if status:
                raise OSError(abs(status), "kernel rejected TCP diagnostic dump")
            if kind == 3:
                yield None
                return
        elif kind == _SOCK_DIAG_BY_FAMILY:
            yield body
        else:
            raise OSError("unexpected TCP diagnostic message type")


def _dump(family):
    """Request INET_DIAG_INFO, only for TCP_ESTABLISHED in this namespace."""
    if not hasattr(socket, "AF_NETLINK"):
        raise OSError(errno.EAFNOSUPPORT, "TCP window monitoring requires Linux")
    req = struct.pack("=BBBBI48x", family, socket.IPPROTO_TCP,
                      1 << (_INET_DIAG_INFO - 1), 0, 1 << _TCP_ESTABLISHED)
    msg = _HEADER.pack(_HEADER.size + len(req), _SOCK_DIAG_BY_FAMILY,
                       0x301, 1, 0) + req  # NLM_F_REQUEST | NLM_F_DUMP
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, _NETLINK_SOCK_DIAG) as s:
        s.settimeout(1)
        s.sendto(msg, (0, 0))
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            data, _, flags, addr = s.recvmsg(65536)
            if not data or flags & socket.MSG_TRUNC or addr[0] != 0:
                raise OSError("invalid TCP diagnostic datagram")
            for body in _messages(data):
                if body is None:
                    return
                yield body
    raise OSError("TCP diagnostic dump did not finish")


def _info(body):
    offset = _MSG_SIZE
    while offset < len(body):
        if len(body) - offset < 4:
            raise OSError("truncated TCP diagnostic attribute")
        length, kind = struct.unpack_from("=HH", body, offset)
        if length < 4 or offset + length > len(body):
            raise OSError("invalid TCP diagnostic attribute")
        if kind == _INET_DIAG_INFO:
            if length < 4 + _TCP_INFO.size:
                raise OSError("truncated TCP_INFO")
            fields = _TCP_INFO.unpack_from(body, offset + 4)
            # tcpi_snd_cwnd, tcpi_rtt (smoothed), tcpi_retrans.
            return fields[18], fields[15], fields[7]
        offset += (length + 3) & ~3
    raise OSError("kernel did not supply TCP_INFO")


def _addresses(values):
    if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 256:
        raise ValueError("supply 1 to 256 numeric TCP monitoring addresses")
    result = {}
    for index, value in enumerate(values):
        if not isinstance(value, str) or "%" in value:
            raise ValueError("numeric TCP monitoring address required")
        ip = ipaddress.ip_address(value)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_unspecified or ip.is_multicast or ip.packed in result:
            raise ValueError("distinct unicast TCP monitoring addresses required")
        result[ip.packed] = index
    return result


def _empty():
    return dict(connections=0, cwnd_segments_min=None, cwnd_segments_max=None,
                cwnd_segments_sum=0, rtt_us_sum=0, tx_queue_bytes=0,
                retrans_out_segments=0, queued_connections=0, queued_cwnd_segments_sum=0)


def _add(tick, cwnd, rtt, retrans, queue):
    if not tick["connections"]:
        tick["cwnd_segments_min"] = tick["cwnd_segments_max"] = cwnd
    tick["connections"] += 1
    tick["cwnd_segments_min"] = min(tick["cwnd_segments_min"], cwnd)
    tick["cwnd_segments_max"] = max(tick["cwnd_segments_max"], cwnd)
    tick["cwnd_segments_sum"] += cwnd
    tick["rtt_us_sum"] += rtt
    tick["tx_queue_bytes"] += queue
    tick["retrans_out_segments"] += retrans
    if queue:
        tick["queued_connections"] += 1
        tick["queued_cwnd_segments_sum"] += cwnd


class _Totals:
    def __init__(self):
        self.data = dict(samples=0, nonempty_samples=0, connection_samples=0,
                         cwnd_segments_min=None, cwnd_segments_max=None, cwnd_segments_sum=0,
                         rtt_us_sum=0, tx_queue_bytes_peak=0, retrans_out_segments_peak=0,
                         queued_connection_samples=0, queued_cwnd_segments_sum=0)

    def record(self, tick):
        data = self.data
        data["samples"] += 1
        if not tick["connections"]:
            return
        if not data["nonempty_samples"]:
            for key in ("cwnd_segments_min", "cwnd_segments_max"):
                data[key] = tick[key]
        data["nonempty_samples"] += 1
        data["connection_samples"] += tick["connections"]
        data["queued_connection_samples"] += tick["queued_connections"]
        for key in ("cwnd_segments_sum", "rtt_us_sum", "queued_cwnd_segments_sum"):
            data[key] += tick[key]
        data["cwnd_segments_min"] = min(data["cwnd_segments_min"], tick["cwnd_segments_min"])
        data["cwnd_segments_max"] = max(data["cwnd_segments_max"], tick["cwnd_segments_max"])
        for key in ("tx_queue_bytes", "retrans_out_segments"):
            data[key + "_peak"] = max(data[key + "_peak"], tick[key])


class Sampler:
    """Bounded state, indexed by position in peer_ips. A failed tick raises
    OSError without changing summary counters. Empty ticks count as samples.
    """
    def __init__(self, local_ips, peer_ips, ports=None):
        self._local = _addresses(local_ips)
        self._peers = _addresses(peer_ips)
        if ports is not None and (not isinstance(ports, (list, tuple, set, frozenset))
                                  or not ports or len(ports) > 4096
                                  or any(type(p) is not int or not 1 <= p <= 65535 or p == 22
                                         for p in ports)):
            raise ValueError("invalid benchmark listen ports")
        self._ports = frozenset(ports) if ports is not None else None
        self._per_peer = [_Totals() for _ in self._peers]
        self._totals = _Totals()

    def _read(self, family, overall, peers):
        for body in _dump(family):
            if len(body) < _MSG_SIZE or body[0] != family:
                raise OSError("invalid inet_diag_msg")
            if body[1] != _TCP_ESTABLISHED:
                continue
            sport, dport = struct.unpack_from("!HH", body, 4)
            if 22 in (sport, dport):
                continue
            if self._ports is not None and sport not in self._ports and dport not in self._ports:
                continue
            width = 4 if family == _IPV4 else 16
            src, dst = body[8:8 + width], body[24:24 + width]
            if family == _IPV6:
                # IPv4 connections accepted by dual-stack IPv6 listeners.
                mapped = b"\0" * 10 + b"\xff\xff"
                if src.startswith(mapped) and dst.startswith(mapped):
                    src, dst = src[12:], dst[12:]
            if src not in self._local or dst not in self._peers:
                continue
            queue = struct.unpack_from("=I", body, 60)[0]  # idiag_wqueue
            cwnd, rtt, retrans = _info(body)
            _add(overall, cwnd, rtt, retrans, queue)
            _add(peers[self._peers[dst]], cwnd, rtt, retrans, queue)

    def sample(self):
        overall = _empty()
        peers = [_empty() for _ in self._peers]
        self._read(_IPV4, overall, peers)
        try:
            self._read(_IPV6, overall, peers)
        except OSError as error:
            if (error.errno != errno.EAFNOSUPPORT or
                    any(len(addr) == 16 for addr in (*self._local, *self._peers))):
                raise
        overall["active_peers"] = sum(bool(row["connections"]) for row in peers)
        self._totals.record(overall)
        for total, row in zip(self._per_peer, peers):
            total.record(row)
        return overall

    def summary(self):
        return dict(self._totals.data,
                    per_peer={str(i): dict(v.data) for i, v in enumerate(self._per_peer)})
