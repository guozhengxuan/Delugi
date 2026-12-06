#!/usr/bin/env python3
"""Select a source-verified bundle and replace this process with its real node CLI."""
import json
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

import counterpart_artifacts


PROFILES = ("simpleit-mempool", "simpleit-dispersed", "autobahn", "autobahn-blips",
            "mysticeti-c", "commit-moonshot")
FORMAT = "delugi-local-counterpart-manifest-v1"
MANIFEST_ENV = "DELUGI_COUNTERPART_MANIFEST"
COMMON_VALUES = {"--protocol", "--config", "--id", "--keygen", "--nodes",
                 "--verify-workload-archive", "--verify-workload-ledger"}
HELP = """counterpart_node.py [--manifest FILE] --protocol NAME [common node arguments]
counterpart_node.py create-manifest FILE BUILD_RECEIPT [BUILD_RECEIPT ...]

Set DELUGI_COUNTERPART_MANIFEST to reuse a manifest across commands.
Pass unified-build.json directly to select any protocol from the unified build.
Pass --protocol NAME --help for the installed bundle's own CLI.
"""


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate JSON key: {name}")
        result[name] = value
    return result


def check_profile(name):
    if name not in PROFILES:
        raise ValueError(f"unsupported counterpart profile {name!r}")


def verified_cli(receipt, profile, expected_hash):
    if counterpart_artifacts.digest(receipt) != expected_hash:
        raise ValueError(f"build receipt SHA-256 mismatch for {profile}")
    executables, _ = counterpart_artifacts.verify_receipt(receipt, profile)
    if counterpart_artifacts.digest(receipt) != expected_hash:
        raise ValueError(f"build receipt changed during verification for {profile}")
    return executables["cli"]


def create_manifest(destination, receipts):
    if not receipts:
        raise ValueError("pass at least one build receipt")
    destination = Path(destination)
    destination = destination.parent.resolve(strict=True) / destination.name
    profiles = {}
    for entry in receipts:
        receipt = Path(entry).resolve(strict=True)
        raw = receipt.read_bytes()
        profile = json.loads(raw, object_pairs_hook=unique_object)["profile"]
        check_profile(profile)
        if profile in profiles:
            raise ValueError(f"multiple receipts for profile {profile}")
        fingerprint = hashlib.sha256(raw).hexdigest()
        verified_cli(receipt, profile, fingerprint)
        profiles[profile] = {"receipt": os.path.relpath(receipt, destination.parent),
                             "sha256": fingerprint}
    record = {"format": FORMAT, "profiles": profiles}
    # Never expose a partially written manifest or replace an existing manifest.
    with tempfile.NamedTemporaryFile(mode="w", dir=destination.parent) as tmp:
        json.dump(record, tmp, indent=2, sort_keys=True)
        tmp.write("\n")
        tmp.flush()
        os.link(tmp.name, destination)


def _verified_bundle(manifest, profile):
    manifest = Path(manifest).resolve(strict=True)
    record = json.loads(manifest.read_bytes(), object_pairs_hook=unique_object)
    if isinstance(record, dict) and record.get("format") == counterpart_artifacts.UNIFIED_FORMAT:
        binaries = counterpart_artifacts.verify_unified(manifest, record, profile, counterpart_artifacts.ROOT)
        return manifest, binaries["cli"]
    check_profile(profile)
    if not isinstance(record, dict) or set(record) != {"format","profiles"} or record["format"] != FORMAT:
        raise ValueError("invalid counterpart bundle manifest")
    profiles = record["profiles"]
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("counterpart manifest contains no profiles")
    for name, item in profiles.items():
        check_profile(name)
        if (not isinstance(item, dict) or set(item) != {"receipt","sha256"}
                or not isinstance(item["receipt"], str) or not item["receipt"]
                or not isinstance(item["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", item["sha256"])):
            raise ValueError(f"invalid build receipt entry for {name}")
    if profile not in profiles:
        raise ValueError(f"profile {profile} has no installed bundle in this manifest")
    entry = profiles[profile]
    receipt = (manifest.parent / entry["receipt"]).resolve(strict=True)
    cli = verified_cli(receipt, profile, entry["sha256"])
    return receipt, cli


def resolve(manifest, profile):
    """Return the executable used by the common node dispatch."""
    _, cli = _verified_bundle(manifest, profile)
    return cli


def resolve_receipt(manifest, profile):
    """Return the pinned, verified build receipt for a campaign controller."""
    receipt, _ = _verified_bundle(manifest, profile)
    return receipt


def forwarded(arguments):
    """Consume the selector's manifest option and keep common-node argv in order."""
    profile = manifest = None
    argv = []
    i = 0
    while i < len(arguments):
        option = arguments[i]
        if option == "--manifest" or option in COMMON_VALUES:
            if i+1 == len(arguments):
                raise ValueError(f"missing argument for {option}")
            value = arguments[i+1]
            i += 2
            if option == "--manifest":
                if manifest is not None:
                    raise ValueError("multiple --manifest arguments")
                manifest = value
                continue
            if option == "--protocol":
                if profile is not None:
                    raise ValueError("choose exactly one --protocol")
                profile = value
            argv.extend((option,value))
        else:
            argv.append(option)
            i += 1
    return manifest, profile, argv


def main(arguments):
    if arguments[:1] == ["create-manifest"]:
        if len(arguments) < 3:
            raise ValueError("expected create-manifest FILE BUILD_RECEIPT [BUILD_RECEIPT ...]")
        create_manifest(arguments[1], arguments[2:])
        return
    manifest, profile, argv = forwarded(arguments)
    if profile is None and argv == ["--help"]:
        print(HELP, end="")
        return
    if profile is None:
        raise ValueError("choose a counterpart with --protocol NAME")
    if manifest is None:
        manifest = os.environ.get(MANIFEST_ENV)
    if not manifest:
        raise ValueError(f"pass --manifest FILE or set {MANIFEST_ENV}")
    cli = resolve(manifest, profile)
    # Preserve cwd, descriptors, signals, PID and caller's protocol-native config.
    os.execv(cli, [str(cli), *argv])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, TypeError, KeyError, OSError) as exc:
        sys.exit(str(exc))
