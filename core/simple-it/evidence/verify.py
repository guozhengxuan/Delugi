#!/usr/bin/env python3
"""Replay native Simple-IT decision evidence in a signed replica archive."""
import argparse
import base64
import collections
import hashlib
import json
from pathlib import Path
import struct
import subprocess


ZERO = bytes(32)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    require(isinstance(value, list) and len(value) == 32 and
            all(type(n) is int and 0 <= n <= 255 for n in value), "invalid native digest")
    return bytes(value)


def public(value):
    result = base64.b64decode(value, validate=True)
    require(len(result) == 32 and base64.b64encode(result).decode() == value, "invalid native public key")
    return result


def u64(value):
    require(type(value) is int and 0 <= value < 2**64, "invalid native round or height")
    return struct.pack("<Q", value)


def header_fields(raw):
    # The native verifier already re-decodes and re-encodes this complete
    # header and checks its native digest and every payload transaction.
    size, = struct.unpack_from("<Q", raw)
    require(size == 44 and len(raw) >= 8 + size + 16 + 64, "truncated native header")
    return (public(raw[8:8 + size].decode()), struct.unpack_from("<Q", raw, 8 + size)[0],
            raw[-32:], raw[-64:-32])


def cut_digest(cut):
    encoded = hashlib.sha512()
    encoded.update(u64(cut["round"]))
    encoded.update(public(cut["proposer"]))
    encoded.update(digest(cut["parent_cut"]))
    for key, tip in sorted(cut["tips"].items(), key=lambda item: public(item[0])):
        encoded.update(public(key))
        encoded.update(digest(tip["header_digest"]))
        encoded.update(u64(tip["height"]))
    return encoded.digest()[:32]


class Replay:
    def __init__(self, variant, cfg):
        self.variant = variant
        self.members = [bytes.fromhex(v) for v in cfg["members"]]
        self.stakes = {}
        self.threshold = None
        self.votes = {}
        self.quorums = set()
        self.cut_certificates = set()
        self.timeouts = set()
        self.last_round = 0
        self.rounds_by_id = {ZERO: 0}
        self.pending_cuts = collections.deque()
        self.lanes = {key: (0, ZERO) for key in self.members}
        self.expected = collections.deque()
        self.applied = 0
        self.indirect = 0
        self.expanded = 0
        self.vote_count = 0

    def committee(self, event):
        require(self.threshold is None, "multiple native committee snapshots")
        self.stakes = {public(k): v for k,v in event["stakes"].items()}
        # The shared benchmark creates identified, equally weighted authorities.
        require(set(self.stakes) == set(self.members) and all(type(s) is int and s == 1 for s in self.stakes.values()),
                "native membership or benchmark voting weights differ")
        f = event["f"]
        require(f == (len(self.members)-1)//3, "native fault budget differs")
        self.threshold = sum(self.stakes.values()) - f
        require(event["threshold"] == self.threshold, "native quorum threshold differs")

    def decide(self, event):
        vote = event["message"]
        r, identifier, source = vote["round"], digest(vote["id"]), public(vote["author"])
        u64(r)
        require(r > 0 and source in self.stakes and public(vote["origin"]) in self.stakes,
                "unrecognized DECIDE identity or round")
        # Mempool buckets by (round, id); Dispersed buckets by header id alone.
        key = (r, identifier) if self.variant == "simpleit-mempool" else identifier
        seen, weight = self.votes.setdefault(key, (set(), 0))
        require(source not in seen, "repeated DECIDE sender")
        seen.add(source)
        weight += self.stakes[source]
        crossed = weight >= self.threshold
        require(event["crossed"] is crossed, "incorrect native DECIDE quorum crossing")
        if crossed:
            self.quorums.add((r, identifier))
        self.votes[key] = (seen, 0 if crossed else weight)
        self.vote_count += 1

    def certificate_tally(self, names):
        keys = [public(k) for k in names]
        require(len(keys) == len(set(keys)) and all(k in self.stakes for k in keys) and
                sum(self.stakes[k] for k in keys) >= self.threshold, "invalid native certificate tally")

    def timeout(self, event):
        certificate = event["certificate"]
        self.certificate_tally(certificate["timeouts"])
        u64(certificate["round"])
        self.timeouts.add(certificate["round"])

    def cut_certificate(self, event):
        require(self.variant == "simpleit-mempool", "unexpected cut certificate profile")
        cert = event["certificate"]
        self.certificate_tally(cert["votes"])
        u64(cert["round"])
        self.cut_certificates.add((cert["round"],digest(cert["cut_id"])))

    def advance(self, r, identifier, parent):
        require(parent in self.rounds_by_id and self.rounds_by_id[parent] < r, "unresolved or non-decreasing parent")
        require(identifier not in self.rounds_by_id and self.last_round < r, "duplicate or disordered application decision")
        earlier = self.rounds_by_id[parent]
        if self.variant == "simpleit-dispersed" and parent == ZERO:
            earlier = self.last_round
        # Guard the range even for malformed local input.
        require(r-earlier-1 <= len(self.timeouts) and all(v in self.timeouts for v in range(earlier+1, r)),
                "missing timeout evidence for skipped rounds")
        self.rounds_by_id[identifier] = r
        self.last_round = r

    def apply(self, event):
        r, anchor = event["round"], digest(event["anchor"])
        require((r, anchor) in self.quorums, "decision lacks matching native DECIDE quorum")
        if self.variant == "simpleit-mempool":
            cuts = event["cuts"]
            require(cuts and cuts[-1]["round"] == r and cut_digest(cuts[-1]) == anchor, "DECIDE/cut anchor mismatch")
            prior = None
            for cut in cuts:
                cr = cut["round"]
                require(public(cut["proposer"]) == self.members[cr % len(self.members)], "wrong native cut leader")
                cid, parent = cut_digest(cut), digest(cut["parent_cut"])
                require(prior is None or parent == prior, "disconnected decided cut path")
                self.advance(cr, cid, parent)
                require(all(public(k) in self.stakes for k in cut["tips"]), "cut contains unknown lane")
                self.pending_cuts.append(cut)
                prior = cid
            self.indirect += len(cuts)-1
        else:
            headers = event["headers"]
            require(event["previous"] == self.last_round and headers and headers[-1]["round"] == r
                    and digest(headers[-1]["id"]) == anchor, "dispersed anchor or previous round mismatch")
            prior = None
            for h in headers:
                hr, hid, parent = h["round"], digest(h["id"]), digest(h["parent"])
                require(prior is None or parent == prior, "disconnected dispersed header chain")
                cert = h["certificate"]
                require(isinstance(cert,dict) and cert["round"] == hr and digest(cert["header_id"]) == hid,
                        "missing/mismatched native availability certificate")
                author = public(cert["origin"])
                require(author == sorted(self.members)[hr % len(self.members)], "wrong dispersed leader")
                self.advance(hr, hid, parent)
                self.expected.append((hr, author, hr, hid, parent))
                prior = hid
            self.indirect += len(headers)-1
        self.applied += 1

    def expand(self, event):
        require(self.variant == "simpleit-mempool" and self.pending_cuts, "lane expansion lacks a decided cut")
        cut = self.pending_cuts.popleft()
        require(event["round"] == cut["round"], "lane expansion round differs from cut")
        by_lane = collections.defaultdict(list)
        ordered = []
        for h in event["headers"]:
            key, height, hid, parent = public(h["author"]), h["height"], digest(h["id"]), digest(h["parent"])
            u64(height)
            ordered.append((height,key,hid))
            by_lane[key].append((height,hid,parent))
            self.expected.append((cut["round"],key,height,hid,parent))
        require(ordered == sorted(ordered), "native complete-cut expansion order differs")
        for k, tip in cut["tips"].items():
            key = public(k)
            old, old_id = self.lanes[key]
            height, tip_id = tip["height"], digest(tip["header_digest"])
            lane = by_lane.pop(key, [])
            require(len(lane) == max(0,height-old), "incomplete or duplicate lane expansion")
            if height <= old:
                continue
            previous = old_id
            for i,(h,hid,parent) in enumerate(lane,old+1):
                require(h == i and parent == previous, "broken lane header chain")
                previous = hid
            require(previous == tip_id, "expanded lane tip differs from decided cut")
            self.lanes[key] = (height, tip_id)
        require(not by_lane, "expanded lane outside decided cut")
        self.expanded += 1

    def event(self, e):
        kind = e["event"]
        if kind == "committee":
            return self.committee(e)
        require(self.threshold is not None, "event before native committee")
        handlers = {"decide":self.decide,"timeout":self.timeout,"cut_certificate":self.cut_certificate,
                    "apply":self.apply,"expand":self.expand}
        require(kind in handlers, "unrecognized decision event")
        return handlers[kind](e)

    def materialized(self, row):
        author, height, hid, parent = header_fields(bytes.fromhex(row["native_header_bincode_hex"]))
        require(self.expected and self.expected.popleft() == (row["round"],author,height,hid,parent),
                "materialized output diverges from native decision sequence")


def records(path, limit):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit, "invalid native journal")
    with path.open("rb") as stream:
        for raw in stream:
            require(len(raw) <= 64*1024**2 and raw.endswith(b"\n"), "invalid native journal record")
            yield json.loads(raw)


def verify(variant, node, configuration, directory):
    node, configuration, directory = Path(node).resolve(), Path(configuration).resolve(), Path(directory).resolve()
    require(variant in {"simpleit-mempool","simpleit-dispersed"}, "unknown Simple-IT profile")
    # Native verifier checks observer signature, config hash, file digests,
    # decoded canonical native headers/requests, signed populations and endpoints.
    args = [node,"verify_evaluation","--configuration",configuration,"--directory",directory]
    result = subprocess.run(args, capture_output=True, timeout=300)
    require(result.returncode == 0 and json.loads(result.stdout)["verified"], "native signed archive failed verification")
    cfg = json.loads(configuration.read_bytes())
    receipt = json.loads((directory / "final.json").read_bytes())
    body = json.loads(bytes.fromhex(receipt["body_hex"]))
    meta = body.get("decision_evidence")
    require(isinstance(meta,dict) and meta.get("format") == "simpleit-native-decisions-v1" and
            meta.get("variant") == variant and meta.get("schema") == 1 and
            meta.get("authentication") == "observer-signed-local-and-mutual-TLS-transcript",
            "missing or incompatible signed decision evidence")
    path = directory / "decisions.jsonl"
    require(meta["file"]["name"] == path.name and path.stat().st_size == meta["file"]["bytes"],
            "decision descriptor size/name mismatch")
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream,"sha256").hexdigest() == meta["file"]["sha256"], "decision file hash mismatch")
    replay = Replay(variant,cfg)
    count = 0
    for event in records(path, cfg["journal_limit_bytes"]):
        replay.event(event)
        count += 1
    require(count == meta["rows"] and replay.applied > 0, "no verified native application decision or wrong row count")
    n_headers = n_transactions = 0
    fingerprint = hashlib.sha256()
    for row in records(directory / "output.jsonl",cfg["journal_limit_bytes"]):
        replay.materialized(row)
        n_headers += 1
        for tx in row["transactions"]:
            if tx["first_seen"]:
                fingerprint.update(bytes.fromhex(tx["request_id"]))
                n_transactions += 1
    require(n_headers > 0 and n_headers == body["output_rows"], "no authenticated delivered header or signed row count mismatch")
    if cfg["total_rate"] * cfg["duration_ms"] // 1000 > 0:
        require(n_transactions > 0, "positive-rate case has no materialized transactions")
    return {"schema":1,"variant":variant,"verified":True,"id":cfg["id"],"run_id":cfg["run_id"],
            "evidence":"observer-signed-local-and-mutual-TLS-transcript","accepted_decides":replay.vote_count,
            "locally_verified_native_cut_certificates":len(replay.cut_certificates),
            "quorum_decisions_with_local_cut_certificate":len(replay.cut_certificates & replay.quorums),
            "distinct_decide_quorums":len(replay.quorums),"timeout_rounds":sorted(replay.timeouts),
            "applied_anchors":replay.applied,"indirect_decisions":replay.indirect,"expanded_cuts":replay.expanded,
            "delivered_headers":n_headers,"decided_headers_pending_at_freeze":len(replay.expected),
            "decided_cuts_awaiting_expansion":len(replay.pending_cuts),"first_seen_transactions":n_transactions,
            "ordered_transaction_sha256":fingerprint.hexdigest()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--variant", required=True, choices=["simpleit-mempool","simpleit-dispersed"])
    p.add_argument("--node", required=True, type=Path)
    p.add_argument("--configuration", required=True, type=Path)
    p.add_argument("--directory", required=True, type=Path)
    args = p.parse_args()
    print(json.dumps(verify(args.variant,args.node,args.configuration,args.directory),sort_keys=True))


if __name__ == "__main__":
    main()
