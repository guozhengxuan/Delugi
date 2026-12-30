"""Export verified Mysticeti-C admission and first local materialization times."""
from pathlib import Path

from cohort_store import ShardedArchive, safe_path, sha_file


def mysticeti_origins(output, result):
    """Yield one (origin, admission_us, output_us) for every scheduled request.

    Both timestamps use the generator epoch on the same validator. Unadmitted
    requests and missing outputs are retained. A late observation during WAL
    sealing cannot extend the declared drain interval.
    """
    path = Path(output)
    hosts = result["hosts"]
    n = len(hosts)
    if (result["status"] != "completed" or n < 4
            or {str(i) for i in hosts} != set(map(str, range(n)))
            or result["agreement"]["native_order_fidelity"]["status"] != "verified"):
        raise ValueError("expected a completed Mysticeti committee with verified WAL prefixes")
    for i in range(n):
        state = hosts[i if i in hosts else str(i)]["result"]
        evidence = state["native_output"]
        archive = ShardedArchive(safe_path(path, f"host-{i}/cohorts/index.json"))
        if (set(archive.ledgers) != {i} or state["replica"] != i or state["status"] != "completed"
                or archive.index_sha256 != state["cohort_archive"]["sha256"]):
            raise ValueError("Mysticeti origin archive identity differs")
        ledger = archive.ledgers[i]
        journal_sha = ledger["native_evidence"]["sha256"]
        start, end = ledger["window_start_us"], ledger["window_end_us"]
        cutoff = ledger["declared_observed_us"]
        if (journal_sha != evidence["journal_sha256"]
                or journal_sha != evidence["proof"]["full_journal_sha256"]
                or journal_sha != sha_file(safe_path(path, f"host-{i}/cohort.jsonl"))
                or cutoff != evidence["declared_observed_us"] or not start < end <= cutoff
                or not cutoff <= ledger["observed_us"] == evidence["frozen_us"]):
            raise ValueError("Mysticeti origin journal or cutoff differs from native proof")
        for seq, r in enumerate(archive.rows(i, "requests")):
            a, b = r["admitted_us"], r["materialized_us"]
            if (r["origin"] != i or seq != r["sequence"]
                    or not start <= r["scheduled_us"] < end
                    or a is not None and (type(a) is not int or not r["scheduled_us"] <= a < end)
                    or b is not None and (type(b) is not int or a is None or not a <= b <= ledger["observed_us"])):
                raise ValueError("invalid Mysticeti local request times or identity")
            yield i, a - start if a is not None else None, b - start if b is not None and b < cutoff else None
