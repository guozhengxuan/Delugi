#!/usr/bin/env python3
"""Package a verified unified Linux release and install it on existing hosts.

The archive contains the selected profile's executables and a public identity
manifest. The full Cargo receipt stays on the builder, including its local
paths and environment. Publication never builds from a legacy checkout.
"""
import argparse
import concurrent.futures
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zlib

import build_unified_native as builder
import counterpart_artifacts as artifacts
import deployment_prepare as prep


KIND = "delugi-unified-native-publication-v1"
TARGET = "x86_64-unknown-linux-gnu"
PROVENANCE = {
    "autobahn": "core/autobahn/PROFILES.json",
    "autobahn-blips": "core/autobahn/PROFILES.json",
    "simpleit-mempool": "core/simple-it/mempool-sources.json",
    "simpleit-dispersed": "core/simple-it/dispersed/sources.json",
    "mysticeti-c": "core/mysticeti/PROVENANCE.json",
    "commit-moonshot": "core/moonshot/PROVENANCE.json",
}


def recipe(profile):
    if profile not in PROVENANCE:
        raise ValueError("unknown unified native profile")
    roles = dict(artifacts.UNIFIED_BINARIES[profile])
    if roles["cli"] == roles["node"]:
        del roles["cli"]
    if profile == "mysticeti-c":
        roles["mysticeti"] = roles.pop("node")
    return {"kind": KIND, "profile": profile, "target": TARGET, "mode": "release",
            "protocol": "mysticeti" if profile == "mysticeti-c" else profile,
            "rustc": builder.RUST, "binaries": roles}


def _source_pin(profile, sources):
    path = prep.ROOT / PROVENANCE[profile]
    provenance = json.loads(path.read_bytes())
    if profile.startswith("autobahn"):
        upstream = provenance["profiles"]["blips" if profile == "autobahn-blips" else "normal"]["commit"]
    elif profile.startswith("simpleit"):
        upstream = provenance["upstream_git_commit"]
    elif profile == "mysticeti-c":
        upstream = provenance["upstream"]["commit"]
    else:
        upstream = provenance["primary_specification"]["doi"]
    inventory = json.dumps(sources, sort_keys=True, separators=(",", ":")).encode()
    return {"upstream": upstream, "provenance_sha256": prep.sha(path),
            "lock_sha256": prep.sha(prep.ROOT / builder.LOCK),
            "source_bundle_sha256": hashlib.sha256(inventory).hexdigest()}


def _manifest(profile, pin):
    selected = recipe(profile)
    files = {"artifacts/" + name: {"mode": 0o755, "type": "file", **pin["binaries"][role]}
             for role, name in selected["binaries"].items()}
    return {"schema": 1, "kind": KIND, "build_recipe": selected, "protocol": selected["protocol"],
            "pin": pin, "source_bundle_sha256": pin["source_bundle_sha256"], "files": files}


def validate_binding(record, profile, *, controller=True):
    """Check selected role, public identities and current source tree on the controller."""
    selected = recipe(profile)
    if record.get("build_recipe") != selected or record.get("protocol") != selected["protocol"]:
        raise ValueError("unified publication recipe or protocol differs")
    pin = record["pin"]
    keys = {"provenance_sha256", "lock_sha256", "source_bundle_sha256", "receipt_sha256"}
    if (set(pin) != keys | {"upstream", "binaries"}
            or any(not re.fullmatch("[0-9a-f]{64}", pin[key]) for key in keys)
            or record.get("source_bundle_sha256") != pin["source_bundle_sha256"]
            or set(pin["binaries"]) != set(selected["binaries"])):
        raise ValueError("unified publication source or role identity differs")
    for binary in pin["binaries"].values():
        if (set(binary) != {"sha256", "bytes"} or type(binary["bytes"]) is not int
                or not 64 <= binary["bytes"] <= prep.MAX_FILE
                or not re.fullmatch("[0-9a-f]{64}", binary["sha256"])):
            raise ValueError("invalid unified executable identity")
    if controller:
        expected = _source_pin(profile, builder.inputs())
        if any(pin[k] != v for k, v in expected.items()):
            raise ValueError("unified native source, lock or provenance changed")


def _elf(header):
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01"
            or header[16:18] not in (b"\x02\x00", b"\x03\x00") or header[18:20] != b"\x3e\x00"):
        raise ValueError("unified native publication requires Linux x86_64 ELF executables")


# A Linux unified archive has at most three ELF files and a 64 KiB manifest.
# The WAL zero map in each Mysticeti executable compresses by >100x. Bound
# the decoded size by the role inventory, not by a generic expansion ratio.
_TAR_OVERHEAD = 128 * 1024
_CHUNK = 1024 * 1024


def _compress(source, destination):
    with source.open("rb") as src, destination.open("xb") as dest:
        with gzip.GzipFile(filename="", mode="wb", fileobj=dest, compresslevel=6, mtime=0) as out:
            shutil.copyfileobj(src, out, _CHUNK)


def _inflate(source, destination, limit):
    """Exactly one gzip member. Check its checksum, end marker and decoded bound."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    size = 0
    digest = hashlib.sha256()
    try:
        with source.open("rb") as src, destination.open("xb") as dest:
            while not inflater.eof:
                block = inflater.unconsumed_tail or src.read(_CHUNK)
                if not block:
                    raise ValueError("truncated native gzip archive")
                data = inflater.decompress(block, min(_CHUNK, limit - size + 1))
                size += len(data)
                if size > limit:
                    raise ValueError("native archive exceeds decoded size limit")
                digest.update(data)
                dest.write(data)
            if inflater.unused_data or src.read(1):
                raise ValueError("unified publication hash changed or trailing gzip data")
    except zlib.error as exc:
        raise ValueError("invalid native gzip archive") from exc
    return digest.hexdigest()


def package(receipt, profile, archive):
    selected = recipe(profile)
    receipt = Path(receipt).resolve(strict=True)
    receipt_sha = prep.sha(receipt)
    products, record = artifacts.verify_receipt(receipt, profile)
    if (record["format"] != artifacts.UNIFIED_FORMAT or record["profile"] != "release"
            or "host: " + TARGET not in record["rustc"].splitlines() or prep.sha(receipt) != receipt_sha):
        raise ValueError("a fixed unified Linux x86_64 release receipt is required")
    pin = _source_pin(profile, record["sources"])
    pin.update(receipt_sha256=receipt_sha, binaries={})
    entries = {}
    for role, name in selected["binaries"].items():
        binary = products["node" if role == "mysticeti" else role]
        entry = prep.file_entry(binary, receipt.parent)
        if (binary.name != name or entry["type"] != "file" or entry["mode"] != 0o755
                or record["artifacts"][name]["sha256"] != entry["sha256"]):
            raise ValueError("unified executable changed before packaging")
        pin["binaries"][role] = {k: entry[k] for k in ("bytes", "sha256")}
        entries["artifacts/" + name] = (binary, entry)
    archive = Path(archive).absolute()
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive.parent) as temporary:
        root = Path(temporary)
        header = root / "manifest.json"
        prep.json_file(header, _manifest(profile, pin))
        entries["manifest.json"] = (header, prep.file_entry(header, root))
        path = root / "bundle.tar"
        prep.archive_files(path, entries)
        if archive.name.endswith(".tar.gz"):
            compressed = root / "bundle.tar.gz"
            _compress(path, compressed)
            path = compressed
        checked = validate(path, profile)
        os.link(path, archive)
    return {"archive": str(archive.resolve()), "sha256": checked["sha256"]}


def validate(archive, profile):
    """Check the entire allowlisted payload before opening a campaign session."""
    path = Path(archive).resolve(strict=True)
    roles = recipe(profile)["binaries"]
    limit = len(roles) * prep.MAX_FILE + _TAR_OVERHEAD
    if path.stat().st_size > limit + _CHUNK:
        raise ValueError("oversized unified publication")
    claimed = prep.sha(path)
    with path.open("rb") as stream:
        compressed = stream.read(2) == b"\x1f\x8b"
    if compressed:
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "bundle.tar"
            tar_hash = _inflate(path, raw, limit)
            tar_bytes = raw.stat().st_size
            manifest = _validate_tar(raw, profile, roles)
    else:
        tar_hash, tar_bytes = claimed, path.stat().st_size
        manifest = _validate_tar(path, profile, roles)
    if claimed != prep.sha(path):
        raise ValueError("unified publication hash changed during validation")
    return {"archive": str(path), "sha256": claimed, "profile": profile,
            "gzip": compressed, "tar_sha256": tar_hash, "tar_bytes": tar_bytes,
            "binaries": manifest["pin"]["binaries"], **manifest}


def _validate_tar(path, profile, roles):
    expected = {"artifacts/" + name for name in roles.values()} | {"manifest.json"}
    files = {}
    with tarfile.open(path, "r:") as source:
        for member in source:
            if member.name not in expected or not member.isfile() or not 0 < member.size <= prep.MAX_FILE:
                raise ValueError("unexpected unified archive member")
            expected.remove(member.name)
            stream = source.extractfile(member)
            if member.name == "manifest.json":
                if member.size > 65536 or member.mode != 0o644:
                    raise ValueError("invalid unified manifest")
                manifest = json.load(stream)
            else:
                _elf(stream.read(64))
                stream.seek(0)
                files[member.name] = {"mode": member.mode, "type": "file", "bytes": member.size,
                                      "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
    if expected:
        raise ValueError("incomplete unified archive")
    validate_binding(manifest, profile)
    if manifest != _manifest(profile, manifest["pin"]) or manifest["files"] != files:
        raise ValueError("unified manifest or executable hash differs")
    return manifest


def _root(nonce):
    if not re.fullmatch("[0-9a-f]{32}", nonce):
        raise ValueError("invalid unified install nonce")
    return Path("/tmp") / ("delugi-build-" + nonce)


def _receipt(record, root):
    rows = [{"name": role, "file": name, "path": str(root / "artifacts" / name),
             **record["pin"]["binaries"][role]}
            for role, name in sorted(record["build_recipe"]["binaries"].items())]
    return {"schema": 1, "protocol": record["protocol"], "recipe": record["build_recipe"],
            "source_bundle_sha256": record["source_bundle_sha256"], "binaries": rows,
            "archive_sha256": record["archive_sha256"], "pin": record["pin"]}


def _host_binaries(record, root, host):
    binaries = {row["name"]: row for row in _receipt(record, root)["binaries"]}
    primary = binaries.get("node", binaries.get("mysticeti"))
    if host.get("binary") != {k: primary[k] for k in ("path", "sha256")}:
        raise ValueError("unified inventory primary differs from publication")
    return binaries


def bound_hosts(publication, profile):
    validate_binding(publication, profile)
    if (publication.get("schema") != 1 or publication["inventory"].get("schema") != 1
            or publication["inventory"].get("protocol") != publication["protocol"]
            or not re.fullmatch("[0-9a-f]{64}", publication["archive_sha256"])):
        raise ValueError("unified publication inventory or archive differs")
    hosts = sorted(publication["inventory"]["hosts"], key=lambda row: row["replica"])
    prep.validate_hosts({"schema": 1, "hosts": hosts})
    root = _root(publication["nonce"])
    receipts = {str(k): v for k, v in publication["receipts"].items()}
    expected = _receipt(publication, root)
    if (len(receipts) != len(hosts) or len(publication["receipts"]) != len(hosts)
            or any(receipts.get(str(h["replica"])) != expected for h in hosts)):
        raise ValueError("unified publication mixes receipts or omits a host")
    return [dict(h, native_binaries=_host_binaries(publication, root, h)) for h in hosts]


def validate_placement(trial):
    """Reject edited dispatch paths before preparing a validator."""
    validate_binding(trial, trial["build_recipe"]["profile"])
    root = _root(trial["publication_nonce"])
    if not re.fullmatch("[0-9a-f]{64}", trial["archive_sha256"]):
        raise ValueError("invalid pinned native archive")
    for index, host in enumerate(trial["hosts"]):
        if host["replica"] != index or host["native_binaries"] != _host_binaries(trial, root, host):
            raise ValueError("native host placement differs from unified publication")


def _check_installed(record, root, *, loader=False):
    if platform.system() != "Linux" or platform.machine() != "x86_64" or sys.version_info < (3, 11):
        raise ValueError("native publication requires Linux x86_64 and Python 3.11+")
    profile = record["build_recipe"]["profile"]
    validate_binding(record, profile, controller=False)
    if (root.stat().st_mode & 0o077 or (root / "artifacts").is_symlink()
            or (root / "manifest.json").is_symlink() or (root / "owner.json").is_symlink()
            or (root / "receipt.json").is_symlink()):
        raise ValueError("unified installation must be private and unlinked")
    if {p.name for p in (root / "artifacts").iterdir()} != set(record["build_recipe"]["binaries"].values()):
        raise ValueError("installed unified role inventory differs")
    if json.loads((root / "manifest.json").read_bytes()) != _manifest(profile, record["pin"]):
        raise ValueError("installed unified manifest differs")
    for item in _receipt(record, root)["binaries"]:
        path = Path(item["path"])
        if (path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK)
                or path.stat().st_mode & 0o7777 != 0o755
                or path.stat().st_size != item["bytes"] or prep.sha(path) != item["sha256"]):
            raise ValueError("installed unified binary differs")
        with path.open("rb") as stream:
            _elf(stream.read(64))
        if loader:
            linked = subprocess.run(["ldd", str(path)], text=True, capture_output=True, timeout=30)
            if linked.returncode or "not found" in linked.stdout + linked.stderr:
                raise ValueError("unified native dynamic-library check failed")


def _unpack(request, root):
    """Authenticate the upload before decoding, then verify every installed member."""
    if "transfer" not in request:
        # Raw releases installed by earlier controllers.
        return prep.unpack_verified(root / "bundle.tar", root, request["archive_sha256"])
    wire = request["transfer"]
    source = root / "bundle.tar.gz"
    validate_binding(request, request["build_recipe"]["profile"], controller=False)
    limit = sum(b["bytes"] for b in request["pin"]["binaries"].values()) + _TAR_OVERHEAD
    if (wire.get("encoding") != "gzip" or source.is_symlink() or not source.is_file()
            or not 0 < source.stat().st_size == wire["bytes"] <= limit + _CHUNK
            or not 0 < wire["tar_bytes"] <= limit
            or request["archive_sha256"] not in (wire["sha256"], wire["tar_sha256"])
            or prep.sha(source) != wire["sha256"]):
        raise ValueError("native transfer identity mismatch")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        raw = Path(tmp) / "bundle.tar"
        if (_inflate(source, raw, wire["tar_bytes"]) != wire["tar_sha256"]
                or raw.stat().st_size != wire["tar_bytes"]):
            raise ValueError("decoded native archive identity mismatch")
        return prep.unpack_verified(raw, root, wire["tar_sha256"])


def _install(request):
    root = prep.owned_root(request)
    with (root / "action.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker = root / "owner.json"
        state = json.loads(marker.read_bytes())
        if (state.get("nonce") != request["nonce"] or state.get("archive_sha256") != request["archive_sha256"]
                or state.get("phase") not in ("prepared", "complete")):
            raise ValueError("unified installation ownership differs or upload interrupted")
        if state["phase"] == "prepared":
            prep.json_file(marker, dict(state, phase="installing"))
            _unpack(request, root)
        _check_installed(request, root, loader=True)
        receipt = _receipt(request, root)
        prep.json_file(root / "receipt.json", receipt)
        prep.json_file(marker, dict(state, phase="complete"))
        return receipt


def check_host(request):
    """Preflight from the packaged runtime, with no source checkout on validators."""
    host = request["host"]
    primary = Path(host["binary"]["path"])
    root = primary.parent.parent
    nonce = root.name.removeprefix("delugi-build-")
    if _root(nonce) != root or prep.owned_root({"nonce": nonce}) != root:
        raise ValueError("unowned unified publication path")
    state = json.loads((root / "owner.json").read_bytes())
    if (state.get("nonce") != nonce or state.get("phase") != "complete"
            or request.get("publication_nonce", nonce) != nonce
            or request.get("archive_sha256", state["archive_sha256"]) != state["archive_sha256"]):
        raise ValueError("unified publication incomplete")
    record = dict(request, archive_sha256=state["archive_sha256"])
    if (host["native_binaries"] != _host_binaries(record, root, host)
            or json.loads((root / "receipt.json").read_bytes()) != _receipt(record, root)):
        raise ValueError("unified host roles or receipt changed")
    _check_installed(record, root)
    return request["pin"]["binaries"]


def publish(inventory, archive, profile, output, *, expected_sha256=None, connection_factory=prep.Connection,
            transfer=None):
    """Install a prebuilt release. Hosts must already exist and be explicitly inventoried."""
    if transfer is not None:
        connection_factory = transfer.connect
    elif connection_factory is prep.Connection:
        from aliyun_bench import campaign_connections
        with campaign_connections(prep.Connection) as factory:
            return publish(inventory, archive, profile, output, expected_sha256=expected_sha256, connection_factory=factory)
    prep.validate_hosts(inventory)
    checked = validate(archive, profile)
    if expected_sha256 is not None and checked["sha256"] != expected_sha256:
        raise ValueError("unified publication archive changed")
    output = Path(output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        # Reuse the compressed release directly. Compress legacy catalogs once
        # per publication, preserving the original raw archive identity.
        wire = Path(checked["archive"])
        if not checked["gzip"]:
            wire = Path(tmp) / "bundle.tar.gz"
            _compress(Path(checked["archive"]), wire)
        return _publish(inventory, checked, profile, output, wire, connection_factory, transfer)


def _publish(inventory, checked, profile, output, wire, connection_factory, transfer):
    nonce = uuid.uuid4().hex
    root = _root(nonce)
    request = {key: checked[key] for key in ("build_recipe", "protocol", "source_bundle_sha256", "pin")}
    request.update(nonce=nonce, archive_sha256=checked["sha256"])
    request["transfer"] = dict(encoding="gzip", sha256=prep.sha(wire), bytes=wire.stat().st_size,
                               tar_sha256=checked["tar_sha256"], tar_bytes=checked["tar_bytes"])
    expected = _receipt(request, root)
    primary = next(row for row in expected["binaries"] if row["name"] in ("node", "mysticeti"))
    prep.json_file(output / "plan.json", request)

    def prepare(connection):
        connection.prepare(nonce, request["archive_sha256"])
        for script in (prep.__file__, builder.__file__, artifacts.__file__, __file__):
            connection.upload(script, str(root / Path(script).name))

    incoming = str(root / "bundle.tar.gz")

    def one(host):
        connection = connection_factory(host)
        if transfer is None:
            prepare(connection)
            connection.upload(wire, incoming)
        response = connection.command([host["python_executable"], str(root / Path(__file__).name), "_install"],
                                      input=json.dumps(request), text=True, capture_output=True, timeout=300)
        receipt = json.loads(response.stdout)
        if receipt != expected:
            raise ValueError("host installed a different unified artifact")
        prep.json_file(output / f"receipt-{host['replica']}.json", receipt)
        return str(host["replica"]), receipt

    hosts = inventory["hosts"]
    if not all(h.get("python_executable") for h in hosts):
        raise ValueError("unified native publication requires an explicit host interpreter")
    if transfer is not None:
        transfer.distribute(wire, incoming, request["transfer"]["sha256"], prepare)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(transfer.workers if transfer else 16, len(hosts))) as pool:
        receipts = dict(pool.map(one, hosts))
    published = [dict(h, binary={k: primary[k] for k in ("path", "sha256")}) for h in hosts]
    result = {**request, "schema": 1, "receipts": receipts,
              "inventory": {"schema": 1, "protocol": request["protocol"], "hosts": published}}
    bound_hosts(result, profile)
    prep.json_file(output / "deployment.json", result)
    return result


def main():
    if sys.argv[1:] == ["_install"]:
        print(json.dumps(_install(json.load(sys.stdin))))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--profile", choices=sorted(PROVENANCE), required=True)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(package(args.receipt, args.profile, args.archive), indent=2))


if __name__ == "__main__":
    main()
