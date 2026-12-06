"""Join the signed Delugi and Commit Moonshot regional ordering replays."""
import argparse
import json
from pathlib import Path
from statistics import mean


def summarize(delugi, moonshot):
    config = moonshot["regional"]
    cases = {}
    for case, moon in moonshot["cases"].items():
        de = delugi[case]
        assert de["n"] == moonshot["n"] == 16
        assert de["delay_bound"] == config["bound"]
        assert de["one_way"] == config["links"]
        assert de["region_assignment"] == config["mapping"]
        assert de["honest"] == moon["honest_replicas"]
        assert de["faulty"] == (config["faults"] if case == "five-split-leaders" else [])
        rows = []
        for d in de["rounds"]:
            view = d["round"]
            blocks = [b for b in moon["blocks"] if b["view"] == view]
            if d["leader"] in de["faulty"]:
                assert len(blocks) == 2
                counts = [len(b["prepare_signers"]["normal"]) for b in blocks]
                assert all(b["all_honest_latency"] is None for b in blocks)
                assert counts == d["split_vote_counts"] == [5, 6]
                rows.append({"view": view, "leader": d["leader"], "split_vote_counts": counts})
                continue
            assert len(blocks) in (1, 2)
            first, winner = blocks[0], blocks[-1]
            assert all(b["payload"] == f"value-{view}" for b in blocks)
            assert len(d["direct"]) == len(d["delivery"]) == len(winner["honest_commits"]) == len(de["honest"])
            assert moon["committed_payloads"].count(first["payload"]) == 1
            reparented = first["id"] != winner["id"]
            if reparented:
                assert first["all_honest_latency"] is None
                assert not any(first["prepare_signers"].values())
                assert first["parent"] != winner["parent"] and winner["mode"] == "fallback"
            else:
                assert len(blocks) == 1
            rows.append({
                "view": view, "leader": d["leader"],
                "delugi_first_send": d["proposal"], "delugi_last_direct": max(d["direct"]),
                "delugi_last_delivery": max(d["delivery"]),
                "moonshot_first_send": first["first_send"], "moonshot_replaced": reparented,
                "moonshot_winning_send": winner["first_send"],
                "moonshot_last_commit": max(winner["honest_commits"]),
            })
        h = [r for r in rows if "split_vote_counts" not in r]
        def ms(stop, start):
            return mean(r[stop] - r[start] for r in h) / 1000
        cases[case] = {
            "honest_proposer_views": len(h), "delugi_originals_committed": len(h),
            "moonshot_originals_committed": sum(not r["moonshot_replaced"] for r in h),
            "delugi_unique_honest_values_delivered": len(h),
            "moonshot_unique_honest_values_committed": len(moon["committed_payloads"]),
            "mean_ms": {
                "delugi_first_send_to_last_direct": ms("delugi_last_direct", "delugi_first_send"),
                "delugi_first_send_to_last_delivery": ms("delugi_last_delivery", "delugi_first_send"),
                "moonshot_first_send_to_same_payload_last_commit": ms("moonshot_last_commit", "moonshot_first_send"),
                "moonshot_winning_send_to_last_commit": ms("moonshot_last_commit", "moonshot_winning_send"),
            },
            "per_view_microseconds": rows,
        }
    return {"regional": config, "cases": cases}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delugi", type=Path, required=True)
    parser.add_argument("--moonshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = summarize(json.loads(args.delugi.read_text()), json.loads(args.moonshot.read_text()))
    args.output.write_text(json.dumps(data, indent=2) + "\n")
