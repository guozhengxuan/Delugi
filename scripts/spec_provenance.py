"""Explicit, fail-closed selection and archival of reviewed paper snapshots.

No runner chooses the newest manifest or updates a hash to match a live source.
Historical schema-1 manifests remain selectable with their original source tree
or an archived ``snapshot/paper`` directory supplied via --paper-repository.
"""
from pathlib import Path, PurePosixPath
import hashlib
import json
import re

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SOURCES = {"protocol/ordering.tex", "protocol/dissemination.tex"}
PAPER_ORDERING_MODE = "recovery"
PAPER_HISTORY_LAG = 3
POA_ENCODINGS = ("poa-v1", "poa-v1+zstd-1")
PROPOSAL_COMPRESSION = ("off", "zstd-1", *POA_ENCODINGS)
PROPOSAL_COUNTERS = ("logical_bytes", "wire_bytes", "written_bytes", "proposals",
                     "compressed", "received_compressed", "rejected_compressed")
N50_MANIFEST = "provenance/spec-2026-12-18-n50.json"
# The paper itself fixes n=3f+1. Only this separately reviewed addendum
# authorizes the exception. A matching wire version alone is insufficient.
N50_REVIEW_SHA256 = "3809a07b3d1930fb7cf0440bd527c8ab815df6102bc9e2c357c89032985fdbff"
N50_PROFILE = "complete-64mib-n50-v1"
N50_COMMITTEE = {"nodes": 50, "faults": 16, "quorum": 34, "amplification": 17}


COMPACT_VOTE_PROOF = "docs/compact-vote-proof.md"
COMPACT_VOTE_SHA256 = "7492dc650c008041601e04685171f15d8366db42b5572f3c9a6c3c388f42852c"


def compact_vote_profile(enabled, mode):
    """Record the opt-in addendum separately from the frozen paper snapshot."""
    if type(enabled) is not bool or (enabled and mode != PAPER_ORDERING_MODE):
        raise ValueError("compact_vote must be boolean and requires full recovery")
    if not enabled:
        return {}
    return {"compact_vote": True, "compact_vote_role": "experimental",
            "compact_vote_proof_sha256": COMPACT_VOTE_SHA256}


def compact_vote_proof():
    raw = (ROOT / COMPACT_VOTE_PROOF).read_bytes()
    if hashlib.sha256(raw).hexdigest() != COMPACT_VOTE_SHA256:
        raise ValueError("compact VOTE proof differs from the selected revision")
    return raw


def compression_options(mode):
    """Keep legacy config bytes unchanged when proposal compression is off."""
    if mode not in PROPOSAL_COMPRESSION:
        raise ValueError("Delugi proposal_compression must be one of " + ", ".join(PROPOSAL_COMPRESSION))
    return {} if mode == "off" else {"proposal_compression": mode}


def compression_profile(mode):
    """Label this wire experiment independently of the signed ordering profile."""
    options = compression_options(mode)
    if options:
        options["proposal_compression_role"] = "experimental"
    return options


def valid_proposal_counts(stats, *, drained):
    """The encoder keeps the original bytes whenever compression would expand them."""
    if (not isinstance(stats, dict)
            or any(type(stats.get(k)) is not int or stats[k] < 0 for k in PROPOSAL_COUNTERS)):
        return False
    return (stats["compressed"] <= stats["proposals"] <= stats["wire_bytes"] <= stats["logical_bytes"]
            and bool(stats["proposals"]) == bool(stats["wire_bytes"])
            and bool(stats["compressed"]) == (stats["wire_bytes"] < stats["logical_bytes"])
            and stats["compressed"] <= stats["logical_bytes"] - stats["wire_bytes"]
            and (not drained or (stats["written_bytes"] >= stats["wire_bytes"]
                                 and bool(stats["written_bytes"]) == bool(stats["wire_bytes"]))))


def add_spec_arguments(parser):
    parser.add_argument("--spec-snapshot", type=Path, required=True,
                        help="reviewed pin (December 17 for paper, December 18 n50 for the 50-member extension, December 8 for legacy)")
    parser.add_argument("--paper-repository", type=Path,
                        help="source tree override, including an archived snapshot/paper directory")


def _relative(path):
    if not isinstance(path, str) or "\\" in path:
        raise ValueError("specification source path must be a relative POSIX path")
    relative = PurePosixPath(path)
    if relative.is_absolute() or ".." in relative.parts or str(relative) != path or path == ".":
        raise ValueError(f"invalid specification source path: {path}")
    return relative


def validate_spec(snapshot_path, paper_repository=None):
    """Read and verify the selected manifest and every pinned source, without writes."""
    snapshot_path = Path(snapshot_path).resolve()
    raw = snapshot_path.read_bytes()
    spec = json.loads(raw)
    if spec.get("schema") not in (1, 2):
        raise ValueError("unsupported specification provenance schema")
    if spec["schema"] == 2 and spec.get("review_status") != "reviewed":
        raise ValueError("specification snapshot has not been explicitly reviewed")
    repository = Path(paper_repository or spec["paper_repository"]).resolve()
    files = spec.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("specification snapshot has no pinned source files")
    verified = []
    seen = set()
    for entry in files:
        relative = _relative(entry["path"])
        if str(relative) in seen:
            raise ValueError(f"duplicate specification source: {relative}")
        seen.add(str(relative))
        expected = entry.get("sha256")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError(f"invalid specification hash: {relative}")
        path = repository / relative
        if not path.resolve().is_relative_to(repository):
            raise ValueError(f"specification source escapes repository: {relative}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected or (
                "bytes" in entry and (type(entry["bytes"]) is not int or len(data) != entry["bytes"])):
            raise RuntimeError(f"Specification changed: {relative}; review and select a fresh provenance snapshot")
        verified.append((str(relative), data, expected))
    if not REQUIRED_SOURCES.issubset(seen):
        raise ValueError("specification snapshot must pin both ordering and dissemination")
    return snapshot_path, raw, spec, repository, verified


def archive_spec(snapshot_path, archive_root, paper_repository=None, *, wire_profile=None, ordering_mode=None, nodes=None):
    """Verify before writing, then return JSON-ready identity and archived source hashes.

    archive_root is normally RUN/snapshot. Call verify_spec_unchanged on the returned
    record before accepting the run to detect concurrent edits to the selected pin
    or source files. The selected manifest is preserved verbatim, never rewritten.
    """
    path, raw, spec, repository, verified = validate_spec(snapshot_path, paper_repository)
    if wire_profile is not None and spec.get("wire_profile") != wire_profile:
        raise ValueError(f"Selected specification does not describe this binary ({wire_profile})")
    digest = hashlib.sha256(raw).hexdigest()
    schedule = (validate_ordering_spec(spec, ordering_mode, nodes=nodes, manifest_sha256=digest)
                if ordering_mode is not None else None)
    archive_root = Path(archive_root)
    manifest_relative = Path("provenance") / path.name
    destination = archive_root / manifest_relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(raw)
    for relative, data, _ in verified:
        destination = archive_root / "paper" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
    return {"selected_manifest": str(path), "manifest_sha256": digest,
            "archived_manifest": manifest_relative.as_posix(),
            "client_date": spec.get("client_date"), "paper_head": spec.get("paper_head"),
            "paper_repository": str(repository),
            "review_status": spec.get("review_status", "historical_snapshot"),
            **({"review": spec["review"]} if digest == N50_REVIEW_SHA256 else {}),
            "files": [{"path": relative, "bytes": len(data), "sha256": digest}
                      for relative, data, digest in verified],
            "claims": spec.get("claims", {}), "wire_profile": spec.get("wire_profile"),
            **({"ordering": schedule} if schedule else {}),
            "selection": "explicit; hashes verified before trial; no automatic latest or hash refresh"}


CURRENT_WIRE_PROFILE = "delugi/reference/ordering/v4-timer-free-obs"
RECOVERY_WIRE_PROFILE = "delugi/reference/ordering/v5-recovery-2026-12-12"
RECOVERY_MODES = {"recovery_timers": "off", "recovery_strict": "strict", "recovery": "strict_and_mixed"}
RECOVERY_MULTIPLIERS = {"progress_catchup": 1, "catchup": 3, "mute": 2, "missing_proposal": 4,
                        "round_timer": 5, "header_missing_body": 1, "header_full_body": 2, "vote_entry": 3}


def wire_profile_for_mode(mode):
    if mode in RECOVERY_MODES:
        return RECOVERY_WIRE_PROFILE
    if mode in (None, "canonical", "cutoff_paced", "progress", "barrier"):
        return CURRENT_WIRE_PROFILE
    raise ValueError("unknown ordering schedule")


def recovery_timing(delta):
    """Durations are relative to different local events, never client latency bounds."""
    return {name + "_ms": factor * delta for name, factor in RECOVERY_MULTIPLIERS.items()}


def validate_recovery_committee(nodes, mode, resource_profile=None, transport=None):
    """Reject unsupported shapes and transport overrides before starting any processes."""
    if mode not in RECOVERY_MODES:
        return
    if nodes < 4 or (nodes - 1) % 3:
        if nodes != 50 or mode != PAPER_ORDERING_MODE:
            raise ValueError("recovery requires n = 3f + 1 or the full n=50 recovery extension")
        if resource_profile not in (None, N50_PROFILE):
            raise ValueError("n=50 recovery requires the complete-64mib-n50-v1 resource profile")
    if nodes not in (31,50):
        return
    # Mirror shared_network::bind_at. The two streams split the per-peer
    # in-flight window but share one aggregate outstanding-byte budget.
    body = (64 if nodes == 50 or resource_profile == N50_PROFILE else 32) * 1024**2
    frame = body + 512 + 8
    minima = {"max_outstanding_bytes": (nodes-1) * frame, "max_inflight_bytes": 2 * frame,
              "max_read_buffer_bytes": frame - 4, "max_inbox_bytes": body,
              "max_reader_connections": 2*(nodes-1), "outbox_capacity": 2,
              "max_inflight_frames": 2, "max_deferred_frames_per_peer": 2}
    for key, minimum in minima.items():
        if (transport or {}).get(key, minimum) < minimum:
            raise ValueError(f"n={nodes} recovery requires transport.{key} >= {minimum}")


def require_n50_review(mode, manifest_sha256):
    if mode != PAPER_ORDERING_MODE or manifest_sha256 != N50_REVIEW_SHA256:
        raise ValueError(f"beyond n = 3f + 1, use full recovery and the reviewed {N50_MANIFEST}")


def n50_ordering():
    return {"ordering_mode": PAPER_ORDERING_MODE, "wire_profile": RECOVERY_WIRE_PROFILE,
            "history_lag": PAPER_HISTORY_LAG, "exclusion": RECOVERY_MODES[PAPER_ORDERING_MODE],
            "committee": N50_COMMITTEE.copy(), "resource_profile": N50_PROFILE,
            "evaluation_role": "reviewed_n50_extension"}


def validate_ordering_spec(spec, mode, *, nodes=None, manifest_sha256=None):
    """Check the evaluation profile before any files are archived or trials scheduled."""
    wire = wire_profile_for_mode(mode)
    if spec.get("wire_profile") != wire:
        raise ValueError(f"Selected specification does not describe this binary ({wire}) for ordering mode {mode}")
    # December 12 permits explicit ablations. The revised manuscript pins the
    # full profile even though the three recovery variants share a wire version.
    schedule = spec.get("scheduling", {})
    revised = ("ordering_mode" in schedule or "history_lag" in schedule
               or any(f["path"] == "paper/appendices/history-lag.tex" for f in spec["files"]))
    if revised and (mode != PAPER_ORDERING_MODE or schedule.get("ordering_mode") != mode
                    or schedule.get("history_lag") != PAPER_HISTORY_LAG
                    or schedule.get("profiles", {}).get(mode) != RECOVERY_MODES[mode]):
        raise ValueError("paper evaluation requires ordering mode recovery, history lag 3 and strict_and_mixed exclusion")
    record = {"ordering_mode": mode, "wire_profile": wire}
    if mode in RECOVERY_MODES:
        record.update(history_lag=PAPER_HISTORY_LAG, exclusion=RECOVERY_MODES[mode])
        if nodes is not None:
            validate_recovery_committee(nodes, mode)
        if nodes == 50:
            require_n50_review(mode, manifest_sha256)
            return n50_ordering()
    return record


def archive_current_spec(snapshot_path, archive_root, paper_repository=None, *, ordering_mode=None, nodes=None):
    """Live runners pass their resolved mode. Preserve omitted-mode legacy replay."""
    return archive_spec(snapshot_path, archive_root, paper_repository,
                        ordering_mode="canonical" if ordering_mode is None else ordering_mode, nodes=nodes)


def verify_spec_unchanged(record):
    """Reject a run assembled across concurrent edits to its selected source snapshot."""
    _, raw, _, _, verified = validate_spec(record["selected_manifest"], record["paper_repository"])
    if hashlib.sha256(raw).hexdigest() != record["manifest_sha256"]:
        raise RuntimeError("selected specification manifest changed during run")
    files = [{"path": relative, "bytes": len(data), "sha256": digest}
             for relative, data, digest in verified]
    if files != record["files"]:
        raise RuntimeError("selected specification sources changed during run")


def scheduling_provenance(options, *, transport="bounded_pipelined_authenticated_tcp"):
    """Label a resolved schedule without conflating conformance and timing claims."""
    mode = options["ordering_mode"]
    origin = {"canonical": "immediate", "progress": "paced",
              "barrier": "full_round_barrier", "cutoff_paced": "cutoff_paced"}
    if mode in RECOVERY_MODES:
        origin[mode] = "cutoff_paced"
    if mode not in origin:
        raise ValueError("unknown ordering schedule")
    bundling = bool(options.get("ordering_batch", False))
    record = {"ordering_mode": mode, "originating_prog": origin[mode],
            "bundling": "immediate_no_fill_timer" if bundling else "off",
            "transport": transport, "release_deadline_ms": options.get("progress_pacing_ms", options.get("round_barrier_ms")),
            "observation_trigger": "round_entry",
            "observation_policy": "Unicast once per entered round. The leader selects its greatest earlier certified base after quorum and waits for n-f proven chains.",
            "required_ablation_cell": origin[mode] + ("/bundle-on" if bundling else "/bundle-off")
                if mode in ("canonical", "progress") else None,
            "theorem_scope": ("Canonical ordering. Readiness is measured from correct-leader entry for r > r_GST; "
                              "direct commit is measured from complete proposal broadcast for r > r_GST+3.")
                if mode == "canonical" else
                "implementation variant; conformance tests do not establish the canonical timing theorem"}
    if mode in RECOVERY_MODES:
        record.update(wire_profile=RECOVERY_WIRE_PROFILE,
                      history_lag=PAPER_HISTORY_LAG,
                      evaluation_role="paper" if mode == PAPER_ORDERING_MODE else "ablation",
                      observation_policy="Fix the first n-f valid observations including self. Choose the greatest immediately constructible earlier certified base or genesis.",
                      exclusion=RECOVERY_MODES[mode], mute_enabled=True, timer_multipliers=RECOVERY_MULTIPLIERS.copy(),
                      admission_clock="first entry through r+2",
                      mute_clock="entry through r+2 and n-f closures at r-3 (waived through r=3), pinned PROG wave",
                      header_full_deadline="max(first header + 2 Delta, first entry through r+1 + 3 Delta)",
                      theorem_scope="5 Delta bounds local completion from post-GST admission. Ordered release and batch output can take longer.")
    if mode in RECOVERY_MODES and len(options.get("addresses", [])) == 50:
        record.update(evaluation_role="reviewed_n50_extension", committee=N50_COMMITTEE.copy())
    record.update(compact_vote_profile(options.get("compact_vote", False), mode))
    if record.get("compact_vote"):
        record.update(evaluation_role="experimental_compact_vote",
                      wire_profile="delugi/reference/compact-vote-v1")
    record.update(compression_profile(options.get("proposal_compression", "off")))
    return record
