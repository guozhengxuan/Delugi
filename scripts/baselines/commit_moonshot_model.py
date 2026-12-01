"""Signed discrete-event ordering fixture for Figures 3 and 4 of Doidge et al., DSN 2024."""

import argparse
from collections import defaultdict
from dataclasses import dataclass
from functools import cached_property, lru_cache
from hashlib import sha256
from heapq import heappop, heappush
from itertools import count
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def encode(fields):
    return json.dumps(fields, separators=(",", ":")).encode()


def digest(fields):
    return sha256(encode(fields)).hexdigest()


@dataclass(frozen=True)
class Block:
    view: int
    parent: str
    payload: str

    @cached_property
    def id(self):
        return digest(["block", self.payload, self.parent])


GENESIS = Block(0, "", "genesis")


@dataclass(frozen=True)
class Ballot:
    sender: int
    kind: str
    view: int
    subject: str
    signature: bytes


class Committee:
    def __init__(self, n):
        if n < 4 or n % 3 != 1:
            raise ValueError("need n = 3f + 1 with f >= 1")
        self.n = n
        self.f = (n - 1) // 3
        self.quorum = n - self.f
        self.keys = [Ed25519PrivateKey.from_private_bytes(
            sha256(encode(["test-only-moonshot-key", i])).digest()) for i in range(n)]
        self.public = [key.public_key() for key in self.keys]

    def sign(self, sender, kind, view, subject):
        data = encode(["commit-moonshot-fixture", self.n, sender, kind, view, subject])
        return Ballot(sender, kind, view, subject, self.keys[sender].sign(data))

    @lru_cache(maxsize=1024)
    def verify(self, vote):
        assert 0 <= vote.sender < self.n
        data = encode(["commit-moonshot-fixture", self.n, vote.sender,
                       vote.kind, vote.view, vote.subject])
        self.public[vote.sender].verify(vote.signature, data)


PREPARE = ("optimistic", "normal", "fallback")
CASES = ("healthy", "silent", "split-then-silent", "split-revealed-then-silent")
M2_CASE = "five-split-leaders"


@dataclass(frozen=True)
class QC:
    kind: str
    view: int
    block: str
    votes: tuple

    @cached_property
    def id(self):
        return digest(["qc", self.kind, self.view, self.block,
                       [(v.sender, v.signature.hex()) for v in self.votes]])

    def verify(self, committee):
        if self == GENESIS_QC:
            return
        assert self.view > 0 and self.kind in PREPARE
        assert len({v.sender for v in self.votes}) == len(self.votes) == committee.quorum
        for vote in self.votes:
            assert (vote.kind, vote.view, vote.subject) == (self.kind, self.view, self.block)
            committee.verify(vote)


GENESIS_QC = QC("genesis", 0, GENESIS.id, ())


@dataclass(frozen=True)
class Timeout:
    ballot: Ballot
    lock: QC

    def verify(self, committee):
        assert self.ballot.kind == "timeout" and self.ballot.subject == self.lock.id
        self.lock.verify(committee)
        committee.verify(self.ballot)


@dataclass(frozen=True)
class TC:
    view: int
    votes: tuple

    @cached_property
    def id(self):
        return digest(["tc", self.view, [v.ballot.signature.hex() for v in self.votes]])

    def verify(self, committee):
        assert len({v.ballot.sender for v in self.votes}) == len(self.votes) == committee.quorum
        for timeout in self.votes:
            assert timeout.ballot.view == self.view
            timeout.verify(committee)


@dataclass(frozen=True)
class Proposal:
    proof: Ballot
    block: Block
    qc: QC | None
    tc: TC | None

    @property
    def mode(self):
        assert self.proof.kind.startswith("propose-")
        return self.proof.kind.removeprefix("propose-")

    @staticmethod
    def subject(block, qc, tc):
        return digest([block.id, qc.id if qc else None, tc.id if tc else None])

    def verify(self, committee):
        view, mode = self.proof.view, self.mode
        assert self.proof.sender == (view - 1) % committee.n
        assert self.block.view == view and mode in PREPARE
        assert self.proof.subject == self.subject(self.block, self.qc, self.tc)
        committee.verify(self.proof)
        if mode == "optimistic":
            assert self.qc is None and self.tc is None
            return
        self.qc.verify(committee)
        assert self.qc.block == self.block.parent and self.qc.view < view
        if mode == "normal":
            assert self.qc.view == view - 1 and self.tc is None
        else:
            self.tc.verify(committee)
            assert self.tc.view == view - 1
            assert self.qc.view >= max(t.lock.view for t in self.tc.votes)


class Replica:
    def __init__(self, sim, who):
        self.sim, self.who = sim, who
        self.view, self.timeout_view = 0, -1
        self.lock = GENESIS_QC
        self.qcs = {GENESIS.id: GENESIS_QC}
        self.blocks = {GENESIS.id: GENESIS}
        self.pending = defaultdict(list)
        self.opt_votes, self.other_votes = {}, {}
        self.future_proposed = set()
        self.received_votes, self.timeouts = defaultdict(dict), defaultdict(dict)
        self.commit_votes = set()
        self.committed = {GENESIS.id: 0}
        self.path = {}
        self.timeout_sends = {}
        self.fallback_entries = {}
        self.first_qc = {}

    def multicast(self, message):
        self.sim.send(self.who, range(self.sim.c.n), message)

    def propose(self, view, mode, parent, qc=None, tc=None):
        if view > self.sim.last or self.who != self.sim.leader(view):
            return
        faulty = self.who in self.sim.faulty
        if faulty and (mode == "optimistic" or view not in self.sim.split_views):
            return
        if faulty:
            # The honest successor is in the X partition. All faulty IDs withhold votes.
            voters = self.sim.partitions(self.who)
            targets = [(f"X-{view}", voters[:self.sim.c.f]), (f"Y-{view}", voters[self.sim.c.f:])]
        else:
            targets = [(f"value-{view}", range(self.sim.c.n))]
        for payload, recipients in targets:
            block = Block(view, parent, payload)
            signature = self.sim.c.sign(self.who, "propose-" + mode, view,
                                        Proposal.subject(block, qc, tc))
            proposal = Proposal(signature, block, qc, tc)
            self.sim.proposals.append((self.sim.now, proposal))
            self.sim.send(self.who, recipients, proposal)
            if faulty and self.sim.reveal:
                # A second signed copy reaches the other partition one vote delay
                # after the first. All honest replicas then have both parent bodies.
                for other in set(range(self.sim.c.n)) - self.sim.faulty - set(recipients):
                    self.sim.schedule(self.sim.now + self.sim.beta + self.sim.rho, other, proposal)

    def enter(self, view, qc=None, tc=None):
        if view <= self.view or view > self.sim.last:
            return
        self.view = view
        self.sim.schedule(self.sim.now + 3 * self.sim.bound, self.who, ("timer", view))
        if tc is not None:
            self.fallback_entries[view] = self.sim.now
            if self.who not in self.sim.faulty:
                self.sim.send(self.who, [self.sim.leader(view)], tc)
            self.propose(view, "fallback", self.lock.block, self.lock, tc)
        else:
            if qc != GENESIS_QC and self.who not in self.sim.faulty:
                self.multicast(qc)
            self.propose(view, "normal", qc.block, qc)
        for proposal in self.pending.pop(view, []):
            self.vote(proposal)

    def vote(self, proposal):
        view, mode, block = proposal.block.view, proposal.mode, proposal.block
        if self.who in self.sim.faulty or self.view != view or self.timeout_view >= view:
            return
        # The application accepts nonempty payloads with locally known ancestry.
        # A speculative child can arrive at a replica missing its faulty parent.
        parent = self.blocks.get(block.parent)
        if not block.payload or parent is None or parent.view >= view:
            return
        while parent != GENESIS:
            ancestor = self.blocks.get(parent.parent)
            if not parent.payload or ancestor is None or ancestor.view >= parent.view:
                return
            parent = ancestor
        if mode == "optimistic":
            if (self.timeout_view >= view - 1 or view in self.opt_votes or view in self.other_votes
                    or (self.lock.view, self.lock.block) != (view - 1, block.parent)):
                return
            self.opt_votes[view] = block.id
        else:
            if view in self.other_votes or (mode == "normal"
                    and self.opt_votes.get(view, block.id) != block.id):
                return
            self.other_votes[view] = block.id
        self.multicast(self.sim.c.sign(self.who, mode, view, block.id))
        if view not in self.future_proposed and self.who == self.sim.leader(view + 1):
            self.future_proposed.add(view)
            self.propose(view + 1, "optimistic", block.id)

    def commit(self, block_id, path):
        while block_id not in self.committed:
            block = self.blocks[block_id]
            self.committed[block_id] = self.sim.now
            self.path[block_id] = path
            block_id, path = block.parent, "ancestor"

    def descends_from(self, child, parent):
        while child != GENESIS.id:
            child = self.blocks[child].parent
            if child == parent:
                return True
        return False

    def see_qc(self, qc):
        qc.verify(self.sim.c)
        if qc == GENESIS_QC:
            return
        # Rules fire using the receipt-time view, before Advance View.
        if (self.who not in self.sim.faulty and qc.block not in self.commit_votes
                and self.timeout_view < qc.view
                and (self.view <= qc.view or any(
                    self.descends_from(child, qc.block) for child in self.commit_votes))):
            self.commit_votes.add(qc.block)
            self.multicast(self.sim.c.sign(self.who, "commit", qc.view, qc.block))
        if qc.block in self.qcs:
            return
        self.qcs[qc.block] = qc
        self.first_qc[qc.block] = self.sim.now
        if qc.view > self.lock.view:
            self.lock = qc
        # A child and parent QC may be observed in either order.
        for block_id, cert in self.qcs.items():
            if block_id == GENESIS.id:
                continue
            parent = self.blocks[block_id].parent
            if parent in self.qcs and self.qcs[parent].view + 1 == cert.view:
                self.commit(parent, "chained")
        self.enter(qc.view + 1, qc=qc)

    def timeout(self, view):
        if self.who not in self.sim.faulty and self.view <= view and self.timeout_view < view:
            self.timeout_view = view
            self.timeout_sends[view] = self.sim.now
            self.multicast(Timeout(self.sim.c.sign(self.who, "timeout", view, self.lock.id),
                                   self.lock))

    def receive(self, event):
        if isinstance(event, Proposal):
            event.verify(self.sim.c)
            self.blocks[event.block.id] = event.block
            if event.qc:
                self.see_qc(event.qc)
            if event.tc:
                self.receive(event.tc)
            if self.view < event.block.view:
                self.pending[event.block.view].append(event)
            else:
                self.vote(event)
        elif isinstance(event, Ballot):
            self.sim.c.verify(event)
            assert event.kind in (*PREPARE, "commit")
            bucket = self.received_votes[(event.view, event.kind, event.subject)]
            bucket[event.sender] = event
            if len(bucket) == self.sim.c.quorum:
                if event.kind == "commit":
                    self.commit(event.subject, "explicit")
                else:
                    self.see_qc(QC(event.kind, event.view, event.subject, tuple(bucket.values())))
        elif isinstance(event, QC):
            self.see_qc(event)
        elif isinstance(event, Timeout):
            event.verify(self.sim.c)
            self.see_qc(event.lock)
            view = event.ballot.view
            votes = self.timeouts[view]
            votes[event.ballot.sender] = event
            if len(votes) >= self.sim.c.f + 1:
                self.timeout(view)
            if len(votes) == self.sim.c.quorum:
                self.receive(TC(view, tuple(votes.values())))
        elif isinstance(event, TC):
            event.verify(self.sim.c)
            if event.view < self.view:
                return
            self.timeout(event.view)
            for message in event.votes:
                self.see_qc(message.lock)
            self.enter(event.view + 1, tc=event)
        else:
            tag, view = event
            assert tag == "timer"
            if self.view == view and view < self.sim.last:
                self.timeout(view)


class Simulation:
    def __init__(self, n, proposal_delay, vote_delay, bound, scenario, views=None, regional=None):
        if not 0 < vote_delay <= proposal_delay <= bound:
            raise ValueError("require 0 < vote_delay <= proposal_delay <= bound")
        self.c = Committee(n)
        self.beta, self.rho, self.bound = proposal_delay, vote_delay, bound
        self.faulty = set() if scenario == "healthy" else {0}
        self.reveal = scenario == "split-revealed-then-silent"
        self.last = n + 4 if views is None else views
        self.split_views = {1} if scenario in CASES[2:] else set()
        self.regional = regional
        if scenario == M2_CASE:
            assert regional and n == 16
            self.faulty = set(regional["faults"])
            self.split_views = {v for v in range(1, self.last + 1) if self.leader(v) in self.faulty}
        if self.last < 2:
            raise ValueError("need at least two views")
        self.now, self.serial, self.queue = 0, count(), []
        self.proposals = []
        self.nodes = [Replica(self, i) for i in range(n)]

    def leader(self, view):
        return (view - 1) % self.c.n

    def partitions(self, leader):
        return [(leader + i) % self.c.n for i in range(1, self.c.n)
                if (leader + i) % self.c.n not in self.faulty]

    def schedule(self, at, who, event):
        heappush(self.queue, (at, next(self.serial), who, event))

    def send(self, sender, recipients, message):
        delay = self.beta if isinstance(message, Proposal) else self.rho
        for recipient in recipients:
            hop = self.regional["links"][sender % 4][recipient % 4] if self.regional else delay
            self.schedule(self.now + (0 if sender == recipient else hop), recipient, message)

    def run(self):
        for node in self.nodes:
            node.enter(1, qc=GENESIS_QC)
        while self.queue:
            self.now, _, who, event = heappop(self.queue)
            self.nodes[who].receive(event)
        honest = [node for node in self.nodes if node.who not in self.faulty]
        blocks = {p.block.id: p.block for _, p in self.proposals}
        unique = {}
        for at, proposal in self.proposals:
            block = proposal.block
            if block.id in unique:
                unique[block.id]["retransmissions"].append([at, proposal.mode])
                continue
            all_commits = [node.committed.get(block.id) for node in honest]
            unique[block.id] = {
                "view": block.view, "payload": block.payload, "id": block.id,
                "parent": block.parent, "first_send": at,
                "mode": proposal.mode, "retransmissions": [],
                "honest_body_holders": [node.who for node in honest if block.id in node.blocks],
                "prepare_signers": {kind: sorted({signer for node in honest
                    for signer in node.received_votes.get((block.view, kind, block.id), {})})
                    for kind in PREPARE},
                "honest_first_qc": [node.first_qc.get(block.id) for node in honest],
                "honest_commits": all_commits,
                "commit_paths": [node.path.get(block.id) for node in honest],
                "all_honest_latency": max(all_commits) - at if None not in all_commits else None,
            }
        # Verify the entire committed chain at every correct replica.
        logs = [tuple(b for b in sorted(node.committed, key=lambda k: node.blocks[k].view)
                      if b != GENESIS.id) for node in honest]
        assert all(log == logs[0] for log in logs)
        parent = GENESIS.id
        for current in logs[0]:
            assert blocks[current].parent == parent
            parent = current
        for view in range(1, self.last + 1):
            if self.leader(view) not in self.faulty:
                assert sum(blocks[b].view == view for b in logs[0]) == 1
        return {"committed_payloads": [blocks[b].payload for b in logs[0]],
                "honest_replicas": [n.who for n in honest],
                "timeout_sends": [n.timeout_sends for n in honest],
                "tc_entries": [n.fallback_entries for n in honest],
                "blocks": list(unique.values())}


def regional_config():
    path = Path(__file__).resolve().parents[2] / "benchmarks/results/delta-wan-2026-11-18/network-matrix.json"
    matrix = json.loads(path.read_text())
    rtt = {(r["from"], r["to"]): round(1000 * r["median_ms"]) for r in matrix["directed_rtt"]}
    links = [[1000 if i == j else (rtt[i, j] + rtt[j, i]) // 4
              for j in range(4)] for i in range(4)]
    return {"links": links, "regions": matrix["regions"], "mapping": "validator_id % 4",
            "faults": [0, 3, 6, 9, 12], "bound": 5 * max(map(max, links))}


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled to validate evidence.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", type=int, default=4)
    parser.add_argument("--proposal-delay", type=int, default=10)
    parser.add_argument("--vote-delay", type=int, default=10)
    parser.add_argument("--delay-bound", type=int, default=100)
    parser.add_argument("--views", type=int, help="default: committee size + 4")
    parser.add_argument("--m2", action="store_true", help="16 validators on the archived regional matrix")
    parser.add_argument("--cases", nargs="+", choices=CASES, default=CASES)
    parser.add_argument("--output", type=argparse.FileType("w"), required=True)
    args = parser.parse_args()
    if args.m2:
        config = regional_config()
        runs = {case: Simulation(16, 1, 1, config["bound"], case, 16, config).run()
                for case in ("healthy", M2_CASE)}
        result = {"n": 16, "time_unit": "microsecond", "regional": config, "cases": runs}
    else:
        runs = {case: Simulation(args.nodes, args.proposal_delay, args.vote_delay,
                                 args.delay_bound, case, args.views).run() for case in args.cases}
        result = {"n": args.nodes, "beta": args.proposal_delay, "rho": args.vote_delay,
                  "Delta": args.delay_bound, "time_unit": "virtual tick", "cases": runs}
    json.dump(result, args.output, indent=2)
    args.output.write("\n")


if __name__ == "__main__":
    main()
