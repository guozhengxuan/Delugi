"""Causal endpoints for archived REPORT traces and current round-entry OBS traces."""
LEGACY = "delugi-causal-trace-v1"
CURRENT = "delugi-causal-trace-v2"


def entry_observations(trace):
    schema = trace.get("schema", LEGACY)
    if schema not in (LEGACY, CURRENT):
        raise ValueError(f"unknown Delugi trace schema: {schema!r}")
    return schema == CURRENT


def consistent_version(traces):
    versions = {entry_observations(trace) for trace in traces}
    if len(versions) != 1:
        raise ValueError("mixed Delugi trace schemas")
    return versions.pop()


def quorum_event(current):
    return "observation_quorum" if current else "observation_pool_fixed"


def construction_start(event, current):
    if current:
        return event["event"] == "admission"
    return event["event"] == "dissemination_outbox" and event["detail"].get("kind") == "REPORT"


def selects_batch(detail, producer, height, current):
    """Fresh suffix membership on a healthy chain; v1 reports used cumulative coverage."""
    if current and height <= detail["frontier_heights"][producer]:
        return False
    return height <= detail["target_heights"][producer]


def validate_pool(first, final, leader, n, current):
    threshold = n - (n - 1) // 3
    for signers in (first, final):
        if (len(set(signers)) != len(signers) or len(signers) < threshold
                or any(type(i) is not int or not 0 <= i < n for i in signers)):
            raise ValueError("invalid OBS pool signers")
    if current:
        if leader not in first or not set(first).issubset(final):
            raise ValueError("final proof pool must retain the leader and first quorum")
    elif len(first) != threshold or list(first) != list(final):
        raise ValueError("frozen pool and construction differ")
