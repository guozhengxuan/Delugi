"""Private, bounded crash diagnostics, separate from authenticated trial evidence."""
import concurrent.futures
import hashlib
import json
import os
import re
import stat
import sys

TAIL = 64 * 1024
FINAL_LIMIT = 4 * 1024 * 1024
RAPTR = ("node.stderr", "supervisor.stderr", "verifier.stderr", "final-errors.json")
NATIVE = ("validator.log", "primary.log", "worker-0.log", "application.log", "verification.stderr")
_SECRET = re.compile(r"password|passwd|authorization|bearer\s|credential|token|secret|"
                     r"(?:signing|private|access|api)[-_ ]?key|keys?_hex|"
                     r"(?:LTAI|AKIA|ASIA|AIza|ghp_)[A-Za-z0-9_-]{16,}|://[^/\s]+@", re.I)
_OPAQUE = re.compile(r"[a-zA-Z0-9+/=_-]{48,}")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _redact(text):
    # Keep Rust panic context but discard entire credential-bearing lines,
    # including multiline private-key material. Never log argv or environments.
    lines = []
    pem = False
    for line in text.splitlines(keepends=True):
        if "-----BEGIN " in line:
            pem = True
        lines.append("[redacted]\n" if pem or _SECRET.search(line) else _OPAQUE.sub("[redacted]", line))
        if "-----END " in line:
            pem = False
    return "".join(lines).encode("utf-8")[-TAIL:].decode("utf-8", errors="ignore")


def _read(root, relative, *, whole=False):
    """Open a regular, singly linked file without following nested symlinks."""
    *directories, name = relative.split("/")
    if set(directories + [name]) & {"", ".", ".."}:
        raise ValueError("invalid diagnostic path")
    fd = os.open(root, _DIR)
    try:
        for directory in directories:
            child = os.open(directory, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)
    try:
        info = os.fstat(file_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or (whole and info.st_size > FINAL_LIMIT)):
            raise ValueError("unsafe diagnostic file")
        length = info.st_size if whole else min(info.st_size, TAIL)
        data = os.pread(file_fd, length, info.st_size - length)
        if len(data) != length:
            raise ValueError("diagnostic changed while reading")
        return info.st_size, data
    finally:
        os.close(file_fd)


def _record(size, data):
    if size > TAIL:
        # Avoid retaining the partial first line of a credential assignment.
        data = data.partition(b"\n")[2] or b"[truncated line redacted]\n"
    return {"source_bytes": size, "text": _redact(data.decode(errors="replace"))}


def control(root, name):
    """Bound and pin each control file used for diagnostic attribution."""
    return json.loads(_read(root, name, whole=True)[1])


def tail(root, relative):
    try:
        return _record(*_read(root, relative))
    except (OSError, ValueError):
        return None


def stream_tail(stream):
    """Capture private temporary SSH stderr without persisting a raw copy."""
    try:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - TAIL))
        return _record(size, stream.read(TAIL))
    except (OSError, ValueError):
        return None


def _raptr_errors(root, replica, nonce, binding):
    """Extract only whitelisted fields. This is not a verified receipt."""
    try:
        pending = False
        try:
            size, raw = _read(root, f"replicas/node-{replica}/final.json", whole=True)
        except FileNotFoundError:
            # A crash during trace export can leave only the signed failure
            # marker. Never substitute it for an existing terminal receipt.
            pending = True
            size, raw = _read(root, f"replicas/node-{replica}/final.pending.json", whole=True)
        final = json.loads(raw)
        body = final["body"]
        if (final["signer"] != replica or body["id"] != replica or body["run_id"] != nonce * 2
                or body["configuration_sha256"] != binding or body["status"] not in ("failed", "completed")
                or (pending and body["status"] != "failed")):
            return None
        fields = {"status": body["status"], "verified": False}
        if pending:
            fields["provisional_receipt"] = True
        for phase, keys in {
            "output_snapshot": ("published_transactions", "pending_transactions", "pending_payload_bytes",
                                "published_sections", "pending_slices", "resolved_pending_slices"),
            "counts": ("native_commit_transactions", "unique_eligible_output", "retained_admitted_transactions"),
            "async_transport": ("maximum_leased_bytes", "maximum_pending_bytes", "leased_bytes"),
            "transport": ("maximum_inbox_payload_bytes", "maximum_retained_outbound_bytes", "resource_exhaustions"),
        }.items():
            snapshot = body.get(phase, {})
            counters = {k: snapshot[k] for k in keys
                        if type(snapshot.get(k)) is int and 0 <= snapshot[k] < 2**64}
            if counters:
                fields[phase] = counters
        admission = body.get("batch_admission")
        if isinstance(admission, dict) and isinstance(admission.get("peers"), list):
            def safe_counts(row, keys):
                return {k: row[k] for k in keys if isinstance(row, dict)
                        and type(row.get(k)) is int and 0 <= row[k] < 2**64}
            admission_fields = safe_counts(admission, ("per_peer_pending_bytes", "per_peer_pending_frames", "local_waits"))
            admission_fields["peers"] = [safe_counts(peer, (
                "waiting_bytes", "waiting_frames", "peak_bytes", "peak_frames", "deferred",
                "resumed", "refused", "refused_payload_bytes")) for peer in admission["peers"][:50]]
            fields["batch_admission"] = admission_fields
        for label, value in (("error", body.get("error")),
                             ("async_transport.terminal_error", body.get("async_transport", {}).get("terminal_error")),
                             ("counts.ingress_error", body.get("counts", {}).get("ingress_error"))):
            if isinstance(value, str):
                fields[label] = _redact(value)[:1024]
        for phase in ("executor_at_freeze", "executor_at_cleanup"):
            snapshot = body.get(phase, {})
            counters = {key: snapshot[key] for key in ("panicked", "rejected_capacity", "rejected_closed",
                        "queued_async", "queued_blocking", "active_async", "active_blocking")
                        if type(snapshot.get(key)) is int and 0 <= snapshot[key] < 2**64}
            failure = snapshot.get("failure")
            if isinstance(failure, str):
                counters["failure"] = _redact(failure)[:1024]
            elif isinstance(failure, dict) and isinstance(failure.get("Panicked"), str):
                counters["panic"] = _redact(failure["Panicked"])[:1024]
            elif isinstance(failure, dict) and "Capacity" in failure:
                counters["failure"] = "Capacity"
            if counters:
                fields[phase] = counters
        return {"source_bytes": size, "text": json.dumps(fields, indent=2, ensure_ascii=False) + "\n"}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None


def remote(root, replica, nonce, binding, *, raptr=False):
    if type(replica) is not int or replica < 0:
        raise ValueError("invalid diagnostic replica")
    if raptr:
        files = {name: tail(root, name) for name in RAPTR[:-1]}
        files["final-errors.json"] = _raptr_errors(root, replica, nonce, binding)
    else:
        files = {name: tail(root, "logs/" + name) for name in NATIVE[:-1]}
        files["verification.stderr"] = tail(root, "verification.stderr")
    return {"replica": replica, "nonce": nonce, "binding": binding, "files": files}


def collect(output, result, replicas, *, fetch=None, binding=None, raptr=False, local=None):
    """Best effort after cleanup. Only sizes and digests enter result.json."""
    if sys.exc_info()[0] is not None or not replicas or result.get("status") != "failed":
        return
    folder = output / "failure-logs"
    index = result["failure_logs"] = {}

    def save(replica, name, record):
        if name not in (*RAPTR, *NATIVE, "supervisor.log"):
            raise ValueError("unknown diagnostic file")
        if not record:
            return {"available": False}
        size, text = record["source_bytes"], record["text"]
        if type(size) is not int or size < 0 or not isinstance(text, str) or len(text) > TAIL:
            raise ValueError("invalid diagnostic record")
        payload = _redact(text).encode()
        filename = f"replica-{replica}-{name}"
        with os.fdopen(os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                               0o600, dir_fd=directory), "wb") as stream:
            stream.write(payload)
        return {"available": True, "file": f"failure-logs/{filename}", "source_bytes": size,
                "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                "tail_truncated": size > TAIL and name != "final-errors.json"}

    def capture(i):
        report = {}
        if local:
            name, read = local
            report[name] = save(i, name, read(i))
        if fetch:
            try:
                reply = fetch(i)
                if ((reply["replica"], reply["nonce"], reply["binding"]) != (i, result["nonce"], binding)
                        or set(reply["files"]) != set(RAPTR if raptr else NATIVE)):
                    raise ValueError("diagnostic identity mismatch")
                for name in RAPTR if raptr else NATIVE:
                    report[name] = save(i, name, reply["files"][name])
            except Exception:
                report["remote_unavailable"] = True
        return report

    try:
        folder.mkdir(mode=0o700)
        directory = os.open(folder, _DIR)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, len(replicas))) as pool:
                jobs = {i: pool.submit(capture, i) for i in sorted(replicas) if type(i) is int and i >= 0}
                for i, job in jobs.items():
                    try:
                        index[i] = job.result()
                    except Exception:
                        index[i] = {"unavailable": True}
        finally:
            os.close(directory)
    except Exception:
        result["failure_logs_unavailable"] = True


def stopped(summary, nonce):
    return (isinstance(summary, dict) and summary.get("nonce") == nonce
            and type(summary.get("exit_code")) is int and isinstance(summary.get("owned_group_cleanup"), dict)
            and summary["owned_group_cleanup"].get("group_empty") is True
            and not summary.get("cleanup_error"))


TRIAL_PROTOCOLS = frozenset(("delugi", "raptr", "commit-moonshot", "simpleit-mempool",
                             "autobahn", "mysticeti-c"))
CLEANUP_ERRORS = ("cleanup_errors", "network_cleanup_error", "cleanup_acceptance_error",
                  "network_shaping_cleanup_error", "deployment_cleanup_error")


def _restored(network, hosts):
    if (not isinstance(network, dict) or not isinstance(network.get("cleanup"), dict)
            or network.get("echo_cleanup_errors")):
        return False
    cleanup = network["cleanup"]
    if network.get("backend") in ("observed-provider-wan-v1", "observed-gcp-vpc-wan-v1"):
        return (network.get("synthetic_network_changes") is False
                and set(cleanup) == {"synthetic_network_changes"}
                and cleanup["synthetic_network_changes"] is False)
    return (len(cleanup) == len(hosts) and set(map(str, cleanup)) == set(map(str, hosts))
            and all(isinstance(row, dict) and row.get("phase") == "cleared"
                    and isinstance(row.get("cleanup"), dict) and row["cleanup"].get("restored_default") is True
                    for row in cleanup.values()))


def _isolation(result, protocol, phase):
    # Host indices are integers at collection and strings on replay.
    selected = {key: result[key] for key in ("trial_cleanup", "network", "network_shaping",
                "network_shaping_cleanup", "cleanup", "deployment_cleanup", "nonce",
                "process_failures", "supervisor_failures") if key in result}
    selected["protocol"], selected["phase"] = protocol, phase
    normalized = json.loads(json.dumps(selected, allow_nan=False))
    digest = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return dict(schema=1, protocol=protocol, phase=phase, cleanup_sha256=digest)


def _finished_supervisors(result, protocol, nodes):
    """A reaped timeout/abort is not a native crash.

    remote_native.rpc emits "finished" only after checking the worker nonce
    and owned_group_cleanup.group_empty, including 124/125 and nonzero exits.
    Require the matching terminal receipts, never termination requests.
    """
    supervisors = result.get("supervisor_failures", {})
    if not isinstance(supervisors, dict):
        return False
    if not supervisors:
        return True
    cleanup = result.get("cleanup")
    if (protocol not in ("commit-moonshot", "simpleit-mempool", "mysticeti-c", "autobahn")
            or not isinstance(cleanup, dict) or len(cleanup) != nodes
            or set(map(str, cleanup)) != {str(i) for i in range(nodes)}):
        return False
    recorded = {}
    for i, row in cleanup.items():
        if (not isinstance(row, dict) or row.get("state") != "finished" or row.get("error")
                or type(row.get("exit_code")) is not int
                or (protocol == "commit-moonshot" and row.get("key_removed") is not True)):
            return False
        if row["exit_code"]:
            recorded[str(i)] = row["exit_code"]
    return (len(recorded) == len(supervisors)
            and all(type(code) is int and code == recorded.get(str(i)) for i, code in supervisors.items()))


def confirmed(result, protocol, nodes):
    """Require the adapter's explicit terminal evidence, including network restoration."""
    proof = result.get("trial_cleanup")
    marker = result.get("trial_isolation")
    if (not isinstance(marker, dict) or protocol not in TRIAL_PROTOCOLS or not isinstance(proof, dict)
            or result.get("protocol", protocol) != protocol
            or any(result.get(k) for k in (*CLEANUP_ERRORS, "startup_failure", "supervisor_errors"))
            or proof.get("processes_stopped") is not True or proof.get("network_restored") is not True
            or proof.get("hosts") != list(range(nodes)) or any(type(i) is not int for i in proof["hosts"])):
        return False
    phase = marker.get("phase")
    if phase not in ("workload", "verification", "postprocess"):
        return False
    if phase == "postprocess":
        if result.get("status") == "failed" and result.get("failure_kind") != "controller_postprocess":
            return False
    elif result.get("status") != "failed":
        return False
    network = result.get("network", result.get("network_shaping"))
    return (_restored(network, proof["hosts"]) and _finished_supervisors(result, protocol, nodes)
            and marker == _isolation(result, protocol, phase))


def confirm_cleanup(result, replicas, network, *, protocol=None, phase=None):
    """Called only after the adapter has confirmed every owned process group.

    Existing callers authorize native exits only. The explicit phase is for
    started trials where the adapter has also excluded setup/control failures.
    """
    if sys.exc_info()[0] is not None or not replicas or any(result.get(key) for key in CLEANUP_ERRORS):
        return
    hosts = sorted(replicas)
    if not _restored(network, hosts):
        return
    if phase == "postprocess":
        if result.get("status") not in ("completed", "passed", "captured"):
            return
    elif result.get("status") != "failed":
        return
    if protocol is not None or phase is not None:
        if protocol not in TRIAL_PROTOCOLS or phase not in ("workload", "verification", "postprocess"):
            return
        if "network" not in result and "network_shaping" not in result:
            result["network"] = network
    result["trial_cleanup"] = {"hosts": hosts, "processes_stopped": True, "network_restored": True}
    if protocol is not None:
        result["trial_isolation"] = _isolation(result, protocol, phase)
