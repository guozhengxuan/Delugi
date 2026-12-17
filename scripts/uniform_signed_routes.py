"""Per-child loopback routing with one unchanged signed native configuration."""
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from run_raptr_shared_local import atomic_json, sha256
import uniform_replay


SHIM = Path(__file__).with_name("raptr_loopback_routes.c").resolve()


def network(nodes, delay_ms, egress_mbps):
    if not uniform_replay.enabled(delay_ms, egress_mbps):
        return None
    # The existing Darwin shim accepts exactly three or nineteen remote
    # peers. Only four replicas are supported by both local signed runners.
    if nodes != 4 or platform.system() != "Darwin":
        raise ValueError("signed uniform loopback replay requires four replicas on macOS")
    return {"bind": "127.0.0.1", "added_one_way_ms": delay_ms, "egress_mbps": egress_mbps}


def port(address):
    host, value = uniform_replay.delay.address_tuple(address)
    if address != f"{host}:{value}":
        raise ValueError("noncanonical loopback address")
    return value


def mappings(targets, listeners):
    """Map every remote peer exactly once. Never redirect self-delivery."""
    if len(targets) != 4 or len(listeners) != len(targets):
        raise ValueError("expected one route row per validator")
    used = {port(address) for address in targets}
    if len(used) != len(targets):
        raise ValueError("duplicate backend port")
    result = []
    for source, row in enumerate(listeners):
        if len(row) != len(targets) or row[source] != targets[source]:
            raise ValueError("local replica address must be unchanged")
        route = {}
        for index, listener in enumerate(row):
            if source != index:
                value = port(listener)
                if value in used:
                    raise ValueError("overlapping proxy listener or backend")
                used.add(value)
                route[targets[index]] = listener
        result.append(route)
    return result


class SignedRoutes:
    """Own the trial's private macOS shim and the source-specific proxy."""

    def __init__(self, targets, settings, output, active, config, config_sha256):
        self.output, self.active = Path(output), list(active)
        self.config, self.config_sha256 = Path(config), config_sha256
        delay, rate = settings["added_one_way_ms"], settings["egress_mbps"]
        if network(len(targets), delay, rate) != settings or sha256(config) != config_sha256:
            raise ValueError("signed routing settings or native configuration changed")
        self.build = tempfile.TemporaryDirectory(prefix="delugi-signed-routes-", dir="/private/tmp")
        self.library = Path(self.build.name) / "loopback.dylib"
        self.used = set()
        self.proxy = None
        try:
            source_hash = sha256(SHIM)
            flags = ["-Wall", "-Wextra", "-Werror", "-O2", "-dynamiclib"]
            subprocess.run(["clang", *flags, str(SHIM), "-o", str(self.library)], check=True, timeout=60)
            if source_hash != sha256(SHIM):
                raise ValueError("loopback routing source changed during compilation")
            self.proxy = uniform_replay.start(targets, delay, rate)
            self.routes = mappings(targets, self.proxy.addresses_by_source)
            details = {
                "schema": "signed-uniform-routes-v1", "configuration_sha256": config_sha256,
                "network": settings, "active": self.active, "compiler_flags": flags,
                "routing_source_sha256": source_hash, "routing_library_sha256": sha256(self.library),
                "controller_sha256": sha256(__file__),
                "per_child_routes": [{"source": i, "targets_to_proxy": route}
                                     for i, route in enumerate(self.routes)],
            }
            atomic_json(self.output / "routes.json", details)
            self.routes_sha256 = sha256(self.output / "routes.json")
        except BaseException:
            try:
                if self.proxy is not None:
                    self.proxy.close()
            finally:
                self.build.cleanup()
            raise

    def environment(self, source, inherited=None):
        route = self.routes[source]
        self.used.add(source)
        return dict(os.environ if inherited is None else inherited,
                    DYLD_INSERT_LIBRARIES=str(self.library),
                    DELUGI_BENCH_LOOPBACK_PEERS=",".join(
                        f"{port(peer)}={port(proxy)}" for peer, proxy in route.items()))

    def popen(self, source):
        def launch(argv, **kwargs):
            kwargs["env"] = self.environment(source, kwargs.get("env"))
            return subprocess.Popen(argv, **kwargs)
        return launch

    def finish(self):
        try:
            report = uniform_replay.finish(self.proxy, self.output, self.active)
            if (not self.used.issuperset(self.active) or sha256(self.config) != self.config_sha256
                    or sha256(self.output / "routes.json") != self.routes_sha256):
                raise ValueError("missing child routes or changed routing evidence")
            return report
        finally:
            self.build.cleanup()
