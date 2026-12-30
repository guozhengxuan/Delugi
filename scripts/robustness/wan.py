"""Build and resolve bounded single-setting WAN robustness campaigns offline.

This command writes inputs for the existing benchmark controllers. It never
opens a host connection, creates a fleet or launches a workload.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "scripts"))

import compact_campaign as contract

PROTOCOLS = {
    "loss": ("delugi", "raptr", "mysticeti-c"),
    "delay": ("delugi", "raptr"),
    "silence": ("delugi", "commit-moonshot", "simpleit-mempool"),
}


def _common(config):
    duration = config["duration"]
    if (len(config["committees"]) != 1 or len(config["total_honest_input_tps"]) != 1
            or config["repeats"] != 1 or config["supplemental_points_or_reruns_per_curve"]
            or "refinement" in config or duration["warmup_s"] or duration["drain_s"] <= 5):
        raise ValueError("WAN robustness requires a fixed workload, zero warmup and full evidence drain >5s")
    if "delugi" in config["protocols"] and (
            contract.delugi_ordering_mode(config["protocol_options"]["delugi"], config["committees"])
            != "recovery"):
        raise ValueError("WAN robustness requires Delugi recovery with the paper history lag")


def validate_publications(config):
    from robustness import wan_publication as publication
    _common(config)
    schedule = config["schedule"]
    if ("silent_window" in config or len(schedule) != 2*len(config["protocols"])
            or config["duration"]["drain_s"] != 15):
        raise ValueError("one control and one treatment per publication protocol with a 15s drain required")
    seen = set()
    reference = None
    for position in range(0, len(schedule), 2):
        pair = schedule[position:position+2]
        for entry in pair:
            contract.fields(entry, ("protocol", "rate", "publication_test"), "publication arm")
            protocol = entry["protocol"]
            if (protocol not in config["protocols"] or type(entry["rate"]) is not int or
                    entry["rate"] != config["total_honest_input_tps"][0]):
                raise ValueError("publication workload differs from campaign")
            selected = entry["publication_test"]
            publication.validate(selected, config["committees"][0], protocol,
                                 config["duration"]["measure_s"] * 1_000_000)
            common = {k:v for k,v in selected.items() if k != "control"}
            if reference is None:
                reference = common
            if common != reference or common["seed"] != config["seed"]:
                raise ValueError("all publication arms must share one schedule and seed")
            if selected["kind"] == "delay":
                opts = config["protocol_options"][protocol]
                trace = opts.get("causal_trace")
                if ((protocol == "delugi" and (not isinstance(trace, dict) or trace.get("detail_stride") != 1))
                        or (protocol == "raptr" and not opts.get("latency_trace"))):
                    raise ValueError("asymmetric delay requires full publication traces in both arms")
        if (pair[0]["protocol"] != pair[1]["protocol"] or protocol in seen or
                pair[0]["publication_test"]["control"] == pair[1]["publication_test"]["control"]):
            raise ValueError("expected adjacent matched publication control and treatment")
        seen.add(protocol)


def validate_silence(config):
    _common(config)
    if (config["silent_window"] is not True or "schedule" in config
            or set(config["protocols"]) != set(PROTOCOLS["silence"])
            or config["fault_cases"] != ["silent-first-leader"]
            or config.get("fault_input_tps") != config["total_honest_input_tps"][0]):
        raise ValueError("expected the three matched silent-first-leader comparisons")
    opts = config["protocol_options"]
    moonshot = opts["commit-moonshot"]
    simple = opts["simpleit-mempool"]
    if (moonshot.get("view_timeout_multiplier", 3) != 3
            or moonshot.get("dissemination", "local") != "local"
            or simple.get("round_timeout_multiplier") != 8
            or not opts["delugi"].get("causal_trace")):
        raise ValueError("expected 3Δ Commit Moonshot, 8Δ Opt-Mempool-Simple-IT and Delugi tracing")


def check_arm(resolved):
    """Reconstruct controls from the requested schedule before any worker RPC."""
    import campaign_adapters
    config, effective = resolved["requested"], resolved["effective"]
    n, protocol = resolved["nodes"], resolved["protocol"]
    contract.validate(config)
    if contract.publication_schedule(config):
        trials = [contract._identify_trial(contract._scheduled_trial(e,n), i)
                  for i,e in enumerate(config["schedule"])]
        matched = [t for t in trials if t["id"] == effective.get("publication_trial_id")]
        if len(matched) != 1 or resolved.get("trial_id", matched[0]["id"]) != matched[0]["id"]:
            raise ValueError("missing or mismatched publication trial identity")
        config = contract.trial_config(config, matched[0])
    elif not config.get("silent_window"):
        raise ValueError("WAN treatment was not requested")
    expected = campaign_adapters.resolve(config, protocol, n,
                                         effective["total_honest_input_tps"], resolved["case"])
    for field in ("effective", "allocation"):
        if contract.digest(resolved[field]) != contract.digest(expected[field]):
            raise ValueError("WAN treatment or workload differs from the scheduled arm")


def check_evidence(resolved, result, directory, *, recording=False):
    """Check the captured effect at dispatch and before resuming a campaign."""
    if "publication_test" in resolved["effective"]:
        from robustness import wan_publication, wan_metrics
        test = resolved["effective"]["publication_test"]
        proof = wan_publication.verify(directory/"publication", test,
                                       resolved["nodes"], resolved["protocol"])
        if contract.digest(result.get("publication_evidence")) != contract.digest(proof):
            raise ValueError("publication evidence differs from the captured ledgers")
        if recording and "publication_metrics" not in result:
            result["publication_metrics"] = wan_metrics.export(directory, resolved, result)
        else:
            wan_metrics.verify(directory, resolved, result)
    elif resolved["effective"].get("silent_window"):
        from robustness import wan_silent
        observed = wan_silent.analyze(resolved, result, directory)
        if recording and "silent_evidence" not in result:
            result["silent_evidence"] = observed
        elif contract.digest(result.get("silent_evidence")) != contract.digest(observed):
            raise ValueError("silent leader evidence differs from the captured observers")


def profile(scenario, *, paper_repository, nodes=31, rate=3100, delta_ms=2000, seed=91,
            sender=0, early_peer=None, hold_ms=8000):
    """Use the established native profiles and a single committee, load and Δ."""
    base = ROOT / "benchmark/parameters.monitored-n31.example.json"
    params = json.loads(base.read_bytes())
    params["specification"]["paper_repository"] = str(Path(paper_repository).resolve())
    bench, node = params["bench"], params["node"]
    protocols = PROTOCOLS[scenario]
    bench.update(protocols=list(protocols), nodes=[nodes], rate=[rate], runs=1, seed=seed,
                 duration=60 if scenario == "loss" else 30, drain=15 if scenario != "silence" else 10)
    node["Delta_ms"] = delta_ms
    options = node["protocol_options"] = {p:node["protocol_options"].get(p,{}) for p in protocols}
    if scenario == "silence":
        bench.update(cases=["healthy", "silent-first-leader"], faults=1, fault_rate=rate,
                     silent_window=True)
        options["delugi"]["causal_trace"] = dict(detail_stride=64, max_events=100000)
        return params
    if early_peer is None:
        early_peer = next(i for i in (4, 1, 0) if i < nodes and i != sender)
    if scenario == "loss":
        options["delugi"].pop("causal_trace", None)
        options["raptr"].pop("latency_trace", None)
    start, end = (15,35) if scenario == "loss" else (5,14)
    common = dict(kind=scenario, sender=sender, early_peer=early_peer, seed=seed,
                  start_s=start, end_s=end, delay_ms=hold_ms if scenario == "delay" else 0)
    # Interleave within adjacent pairs and reverse their order on the next seed.
    bench["schedule"] = [
        dict(protocol=p, rate=rate, publication_test=dict(common, control=bool((i+seed+j) % 2)))
        for i,p in enumerate(protocols) for j in range(2)]
    return params


def resolve(params):
    if str(ROOT / "benchmark") not in sys.path:
        sys.path.insert(0, str(ROOT / "benchmark"))
    from bench.config import parameters
    import campaign_adapters
    import campaign_execute
    plan = contract.create_plan(parameters(params))
    resolved = campaign_adapters.resolve_plan(plan)
    campaign_execute.validate_resolved(resolved)
    if plan["config"].get("silent_window"):
        from robustness import wan_silent
        cfg = plan["config"]
        wan_silent.plans(cfg, cfg["committees"][0], cfg["total_honest_input_tps"][0])
    return plan, resolved


def generate(target, scenarios, **options):
    # Resolve every arm before writing any files. Never reuse a prior run.
    built = []
    for scenario in scenarios:
        params = profile(scenario, **options)
        plan, resolved = resolve(params)
        built.append((scenario, params, plan, resolved))
    target.mkdir(parents=True, exist_ok=False)
    summaries = []
    for scenario, params, plan, resolved in built:
        files = {"parameters":params, "campaign":plan["config"],
                 "resolved":dict(plan=plan, resolved=resolved, status="resolved", comparison_eligible=False)}
        for name, data in files.items():
            with (target/f"{scenario}.{name}.json").open("x") as f:
                json.dump(data,f,indent=2,allow_nan=False)
                f.write("\n")
        summaries.append(dict(scenario=scenario, trials=len(resolved), sha256=plan["plan_sha256"]))
    return dict(campaigns=summaries, no_cloud_calls=True, no_ssh=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="fresh offline plan directory")
    parser.add_argument("--paper-repository", required=True, type=Path, help="reviewed December 17 source tree")
    parser.add_argument("--scenario", choices=(*PROTOCOLS, "all"), default="all")
    parser.add_argument("--nodes", type=int, choices=contract.SHARED_COMMITTEES[:-1], default=31)
    parser.add_argument("--rate", type=int, default=3100)
    parser.add_argument("--delta-ms", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=91)
    parser.add_argument("--sender", type=int, default=0)
    parser.add_argument("--early-peer", type=int)
    parser.add_argument("--hold-ms", type=int, default=8000)
    args = vars(parser.parse_args())
    scenario = args.pop("scenario")
    scenarios = tuple(PROTOCOLS) if scenario == "all" else (scenario,)
    print(json.dumps(generate(args.pop("output"), scenarios, **args), indent=2))


if __name__ == "__main__":
    main()
