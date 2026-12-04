"""Secondary semantic cross-check of the pre-existing discrete-event model."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "scripts/baselines/commit_moonshot_model.py").is_file())
FIX = ROOT / "benchmarks/fixtures/counterparts/commit-moonshot"
sys.path.insert(0, str(ROOT / "scripts/baselines"))
import commit_moonshot_model as model


class Gated(model.Simulation):
    """Record model emissions and release selected, genuinely emitted signed messages."""
    def __init__(self, absent=()):
        super().__init__(4,10,10,100,"healthy",views=5)
        self.faulty=set(absent)
        self.messages=[]
        self.active=[i for i in range(4) if i not in self.faulty]
        for i in self.active:
            self.nodes[i].enter(1,qc=model.GENESIS_QC)

    def send(self, sender, recipients, message):
        self.messages.append((sender,message))
        super().send(sender,recipients,message)

    def first(self, cls, **attrs):
        return next(m for _,m in self.messages if isinstance(m,cls) and all(getattr(m,k)==v for k,v in attrs.items()))

    def receive(self, message, readers):
        self.now+=1
        for reader in readers:
            self.nodes[reader].receive(message)

    def proposals_for(self, view, mode):
        return next(m for _,m in self.messages if isinstance(m,model.Proposal) and m.block.view==view and m.mode==mode)

    def ballots(self, kind, block, signers, observer=0):
        found=[self.first(model.Ballot,sender=i,kind=kind,subject=block.id,view=block.view) for i in signers]
        for item in found:self.receive(item,[observer])
        return found

    def qc(self, kind, block, signers):
        self.ballots(kind,block,signers)
        result=self.nodes[0].qcs[block.id]
        assert [v.sender for v in result.votes]==signers
        self.receive(result,[i for i in self.active if i!=0])
        return result


def signed_qc(sim, kind, block, signers=(0,2,3)):
    return model.QC(kind,block.view,block.id,tuple(sim.c.sign(i,kind,block.view,block.id) for i in signers))


def signed_proposal(sim,block,mode,qc=None,tc=None):
    voter=sim.leader(block.view)
    proof=sim.c.sign(voter,"propose-"+mode,block.view,model.Proposal.subject(block,qc,tc))
    return model.Proposal(proof,block,qc,tc)


def effects(messages, names):
    result=[]
    for who,m in messages:
        if isinstance(m,model.Proposal):
            info=(who,"send-"+m.mode+"-proposal",m.block.view,names.get(m.block.id))
        elif isinstance(m,model.Ballot):
            info=(who,"send-"+m.kind+"-vote",m.view,names.get(m.subject))
        elif isinstance(m,model.Timeout):
            info=(who,"send-timeout",m.ballot.view,None)
        else:
            continue
        result.append(info)
    return result


def replay(case):
    healthy=case["case"]=="healthy"
    s=Gated(case["unavailable"])
    names={}
    snapshots=[]
    certs={}
    last=0
    def snapshot():
        nonlocal last
        expected=case["steps"][len(snapshots)]
        n=s.nodes[0]
        insertion=[names[bid] for bid in n.committed if bid!=model.GENESIS.id]
        # Simulation.run exposes view-sorted committed blocks, independently shielded
        # from dictionary insertion order inside Replica.commit.
        ordered=[names[bid] for bid in sorted(n.committed,key=lambda b:n.blocks[b].view) if bid!=model.GENESIS.id]
        emitted=effects(s.messages[last:],names)
        required=[(e["node"],e["kind"],e["view"],e.get("block_label")) for e in expected["required_effects"]]
        assert all(e in emitted for e in required),(case["case"],expected["name"],required,emitted)
        assert ordered==expected["output_blocks"],(expected["name"],ordered,expected["output_blocks"])
        snapshots.append({"step":expected["name"],"committed_blocks_in_model_report_order":ordered,
                          "internal_commit_insertion_order":insertion,"required_effects_observed":required})
        last=len(s.messages)
    first=s.proposals_for(1,"normal")
    names[first.block.id]="H1" if healthy else "R1"
    s.receive(first,s.active)
    if healthy:
        opt=s.proposals_for(2,"optimistic");names[opt.block.id]="H2";snapshot()
    q1=s.qc("normal",first.block,[0,1,2] if healthy else [0,2,3])
    certs["H-Q1" if healthy else "R-Q1"]=[b.sender for b in q1.votes]
    snapshot()
    if healthy:
        s.receive(opt,s.active)
        s.ballots("optimistic",opt.block,[0,2]);snapshot()
        s.ballots("optimistic",opt.block,[3])
        child=opt.block
        q2=s.nodes[0].qcs[child.id];certs["H-Q2"]=[v.sender for v in q2.votes]
        s.receive(q2,[1,2,3]);snapshot()
    else:
        for i in (0,2):s.receive(("timer",2),[i])
        def emitted_timeout(who):
            return next(m for sender,m in s.messages if isinstance(m,model.Timeout) and sender==who and m.ballot.view==2)
        t0,t2=emitted_timeout(0),emitted_timeout(2)
        for t in (t0,t2):s.receive(t,[3])
        t3=emitted_timeout(3)
        assert all(t.lock==q1 for t in (t0,t2,t3));snapshot()
        for t in (t0,t2,t3):s.receive(t,[2])
        tc=s.first(model.TC,view=2);certs["R-T2"]=[t.ballot.sender for t in tc.votes]
        s.receive(tc,[0,3])
        fallback=s.proposals_for(3,"fallback");names[fallback.block.id]="R3"
        assert fallback.qc==q1 and fallback.block.parent==first.block.id;snapshot()
        s.receive(fallback,s.active)
        child=fallback.block
        q2=s.qc("fallback",child,[0,2,3]);certs["R-Q3"]=[v.sender for v in q2.votes];snapshot()
    votes=s.ballots("commit",child,[0,2]);s.receive(votes[-1],[0]);snapshot()
    votes+=s.ballots("commit",child,[3]);certs["H-C2" if healthy else "R-C3"]=[v.sender for v in votes];snapshot()
    for msg in ([q1,q2] if healthy else [tc,q2])+votes:s.receive(msg,[0])
    snapshot()
    assert len(snapshots)==len(case["steps"])
    assert certs=={c["name"]:[v["signer"] for v in c["votes"]] for c in case["certificates"]}
    return {"name":case["case"],"checkpoints":snapshots,"model_signed_voters":certs,
            "paths":{names[b]:p for b,p in s.nodes[0].path.items()},"native_transaction_outputs":"not represented"}


def probes(frozen):
    out=[]
    for ix,expected in enumerate(frozen["probes"]):
        s=Gated();node=s.nodes[0]
        a=model.Block(1,model.GENESIS.id,"A");b=model.Block(2,a.id,"B")
        node.blocks.update({a.id:a,b.id:b})
        q1=signed_qc(s,"normal",a);q2=signed_qc(s,"optimistic",b)
        if ix<2:
            if ix==1:node.timeout(1)
            checks=[]
            for qc in ([q2,q1,q1] if ix==0 else [q2,q1]):
                before=len(s.messages);node.receive(qc)
                checks.append([("A" if m.subject==a.id else "B") for who,m in s.messages[before:]
                               if who==0 and isinstance(m,model.Ballot) and m.kind=="commit"])
            assert checks==expected["expect_new_commit_votes_by_event"]
        elif ix==2:
            node.receive(q1)
            checks=[]
            for mode in ("optimistic","normal","normal"):
                before=len(s.messages)
                node.receive(signed_proposal(s,b,mode,None if mode=="optimistic" else q1))
                checks.append([m.kind+"(B)" for who,m in s.messages[before:]
                               if who==0 and isinstance(m,model.Ballot) and m.kind in model.PREPARE])
            assert checks==expected["expect_new_prepare_votes_by_event"]
        else:
            node.receive(q1)
            tc=model.TC(2,tuple(model.Timeout(s.c.sign(i,"timeout",2,lock.id),lock)
                                 for i,lock in ((0,q1),(2,model.GENESIS_QC),(3,q1))))
            node.receive(tc)
            candidate=model.Block(3,model.GENESIS.id,"low rank")
            msg=signed_proposal(s,candidate,"fallback",model.GENESIS_QC,tc)
            n=len(s.messages)
            try:node.receive(msg)
            except AssertionError:pass
            else:raise AssertionError("fallback below TC maximum accepted")
            assert len(s.messages)==n
            checks=[[]]
            assert checks==expected["expect_new_prepare_votes_by_event"]
        out.append({"probe":ix+1,"actual":checks,"matches_frozen":True})
    return out


def main():
    if not __debug__:raise ValueError("model verification relies on Python asserts; omit -O")
    p=argparse.ArgumentParser();p.add_argument("--output",required=True,type=Path);p.add_argument("--expect",type=Path)
    args=p.parse_args()
    vectors=json.loads((FIX/"vectors.json").read_bytes())
    rules=json.loads((FIX/"rule-probes.json").read_bytes())
    profiles={}
    for name in ("healthy","silent","split-then-silent","split-revealed-then-silent"):
        result=model.Simulation(4,10,10,100,name,8).run()
        profiles[name]={"committed_block_payloads":result["committed_payloads"],
                       "timeout_sends":result["timeout_sends"],"tc_entries":result["tc_entries"],
                       "blocks":[{k:b[k] for k in ("view","payload","first_send","honest_commits","commit_paths","all_honest_latency")} for b in result["blocks"]]}
    dig=lambda p:sha256(p.read_bytes()).hexdigest()
    record={"scope":"Python discrete-event model only","n":4,"proposal_delay":10,"vote_delay":10,"configured_bound":100,"views":8,
            "inputs":{"model":dig(Path(model.__file__)),"independent_vectors":dig(FIX/"vectors.json"),"paper_rule_probes":dig(FIX/"rule-probes.json")},
            "native_model_scenarios":profiles,"gated_schedules":[replay(c) for c in vectors["cases"]],"rule_probes":probes(rules)}
    data=json.dumps(record,indent=2)+"\n"
    if args.expect and json.loads(data)!=json.loads(args.expect.read_bytes()):raise ValueError("secondary model result differs from frozen record")
    args.output.write_text(data)
    print("Compared four timing-model scenarios, fourteen gated checkpoints, seven voter sets and four rule probes.")

if __name__=="__main__":main()
