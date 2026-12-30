"""Join an asymmetric publication to local evidence without ordering guest clocks."""
from collections import defaultdict
from pathlib import Path
import json


def observe_frontiers(events, sender, start, rows):
    """Tap the already verified Delugi stage stream while the guest consumes it."""
    inputs = {}
    for event in events:
        kind, d, r = event["event"], event["detail"], event["round"]
        if kind == "input_membership":
            if r in inputs:
                raise ValueError("duplicate Delugi input")
            choices, bases = d["target_heights"], d["frontier_heights"]
            if len(choices) != len(bases) or any(x < y for x,y in zip(choices,bases)):
                raise ValueError("inconsistent producer frontiers")
            inputs[r] = dict(round=r, height=choices[sender],
                other_advances=sum(k!=sender and x>y for k,(x,y) in enumerate(zip(choices,bases))),
                tips=[item["heights"][sender] for item in d["pool"]])
        elif kind == "ordering_outbox" and d["kind"]=="PROPOSE":
            row = inputs.pop(r)
            rows.append(dict(row,leader=d["signer"],elapsed_us=event["at_us"]-start))
        yield event


def _delugi(result, plan, n):
    height = int(result["publication_evidence"]["target_key"].split("-")[0])
    peers = result["publication_inputs"]
    if len(peers) != n:
        raise ValueError("missing Delugi observer")
    rows = []
    for i, proposals in enumerate(peers):
        for item in proposals:
            if item["leader"] != i or (item["round"]-1)%n != i or not 0 <= item["other_advances"] < n:
                raise ValueError("wrong leader or advancing producer count")
            rows.append(dict(round=item["round"], leader=i, elapsed_us=item["elapsed_us"],
                early_peer=i==plan["early_peer"], other_advances=item["other_advances"],
                including_height=item["height"]>=height,
                supporters=sum(t>=height for t in item["tips"])))
    rows.sort(key=lambda item:item["round"])
    if not rows or len({p["round"] for p in rows}) != len(rows):
        raise ValueError("missing or duplicate Delugi proposal evidence")
    return dict(producer=plan["sender"],height=height,proposals=rows,
                first_including_round=next((r["round"] for r in rows if r["including_height"]), None))


def _local_prefix(events, index, n):
    """Use one observer's receive history at its own first CC vote."""
    heard = {}
    view = first = inclusion = None
    for e in events:
        if e["event"]=="qc_vote_received":
            voter = e["peer"]
            if not 0 <= voter < n or not 0 <= e["prefix"] <= 8:
                raise ValueError("bad prefix vote")
            heard[voter] = max(heard.get(voter,0), e["prefix"])
        elif e["event"]=="cc_vote_sent" and view is None:
            view = dict(prefix=e["prefix"],received=len(heard),
                        supporting=sum(p>index for p in heard.values()) if index>=0 else None)
        elif e["event"]=="committed":
            if e["include_proofs"] and first is None:
                first = e
            if inclusion is None and (e["include_proofs"] if index<0
                                      else e["from_prefix"]<=index<e["to_prefix"]):
                inclusion = e["at_us"]
    if first is not None and inclusion is not None and inclusion < first["at_us"]:
        raise ValueError("commit extension precedes first local commit")
    return dict(first_cc_vote=view,first_prefix=first["to_prefix"] if first else None,
                extension_us=inclusion-first["at_us"] if first and inclusion is not None else None)


def _raptr(output, result, plan, n):
    import raptr_trace
    from figure4_prefix import sections
    from raptr_latency_decomposition import batch_key, block_key
    from robustness.wan_publication import file_hash
    config = json.loads((output/"config.json").read_bytes())
    if file_hash(output/"config.json") != result["configuration_sha256"]:
        raise ValueError("Raptr configuration changed")
    def events(i):
        path = output/"replicas"/f"node-{i}"/"latency-trace.json"
        with raptr_trace.read(path,config,result["configuration_sha256"],i,
                              result["evidence"][str(path)]) as tr:
            yield from tr["events"]

    digests = result["publication_evidence"]["target_key"].split("+")
    if len(digests)!=len(set(digests)):
        raise ValueError("ambiguous Raptr target digests")
    keys, selected, emitted = {}, {}, {}
    for i in range(n):
        for e in events(i):
            kind = e["event"]
            if i==plan["sender"] and kind=="batch_broadcast":
                key = batch_key(e["batch"])
                if key[-1] in digests and keys.setdefault(key[-1],key)!=key:
                    raise ValueError("ambiguous Raptr publication")
            elif kind=="proposal_payload_selected":
                if any(b["digest"] in digests for b in e["batches"]):
                    r = e["round"]
                    if r in selected or r%n!=i:
                        raise ValueError("ambiguous selecting Raptr leader")
                    selected[r] = sections(e)
            elif kind=="proposal_emitted":
                block = block_key(e)
                if block[0]%n!=i or block[0] in emitted:
                    raise ValueError("ambiguous Raptr proposal")
                emitted[block[0]] = block
    if set(keys)!=set(digests):
        raise ValueError("missing original Raptr broadcast in sender trace")
    appearances = {d:[] for d in digests}
    blocks = defaultdict(list)
    for r in sorted(selected):
        if r not in emitted:
            continue
        for digest,key in keys.items():
            if key in selected[r]:
                entry = dict(round=r,leader=r%n,early_peer=r%n==plan["early_peer"],
                             digest=emitted[r][1],subblock=selected[r][key],observers=[])
                appearances[digest].append(entry)
                blocks[emitted[r]].append(entry)
    if blocks:
        for i in range(n):
            local = defaultdict(list)
            for e in events(i):
                if e["event"] in ("committed","qc_vote_received","cc_vote_sent"):
                    key = block_key(e)
                    if key in blocks:
                        local[key].append(e)
            for block, entries in blocks.items():
                for entry in entries:
                    entry["observers"].append(dict(replica=i,**_local_prefix(local[block],entry["subblock"],n)))
    return dict(producer=plan["sender"],early_peer=plan["early_peer"],storage_support=(n-1)//3+1,
                indexing="zero-based optimistic subblocks, -1 for proof inclusion",
                appearances=appearances,selected_by_early_peer=any(
                   e["early_peer"] for group in appearances.values() for e in group))


def describe(output, resolved, result):
    plan, n = resolved["effective"]["publication_test"], resolved["nodes"]
    if resolved["protocol"]=="delugi":
        report = _delugi(result,plan,n)
    else:
        report = _raptr(Path(output),result,plan,n)
    return dict(report, target=result["publication_evidence"]["target_key"],
                clock="Observer-local milestones. No ordering of events across hosts.",
                scope="Delivery to the early peer does not guarantee selection or truncation.")
