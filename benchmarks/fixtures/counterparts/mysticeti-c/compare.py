"""Export input-only fixtures or compare a port's replay with the frozen reference."""
import argparse,json,hashlib,pathlib,sys
PIN="96fd83154bb5e168def9a81ee8f3e90e94e46a2e"
def read(p):
    return json.loads(p.read_bytes())
def inputs(corpus):
    return {"schema":1,"source_commit":PIN,"committee_size":4,"stake":[1,1,1,1],
            "wave_length":3,"leaders_per_round":2,"pipeline":True,
            "cases":{case:{"blocks":[{"slot":key,**b} for key,b in body["input"].items()],
                           "cutoff_heights":body["heights"],"wrong_signer_block_hex":body["wrong_signer_block_hex"]}
                     for case,body in corpus["cases"].items()}}
def expected(corpus):
    return {"schema":1,"source_commit":PIN,"cases":{
        case:{"decisions":c["decisions"],"deliveries":c["deliveries"],
              "wrong_signer_rejected":True,"repoll_empty_at_all_cutoffs":True,
              "verified_non_genesis_inputs":sum(not k.startswith("0:") for k in c["input"])}
        for case,c in corpus["cases"].items()}}
def compare(corpus,observed):
    want=expected(corpus)
    if want.keys()!=observed.keys() or want["schema"]!=observed["schema"] or want["source_commit"]!=observed["source_commit"]:
        raise ValueError("incorrect top-level fields, corpus SHA, or schema")
    if set(want["cases"])!=set(observed["cases"]):raise ValueError("incorrect case set")
    for case,row in want["cases"].items():
        actual=observed["cases"][case]
        for field,v in row.items():
            if actual.get(field)!=v:
                raise ValueError(f"{case}/{field} differs from the reference")
        if set(actual)!=set(row):raise ValueError(f"{case}: unexpected fields")
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("corpus",type=pathlib.Path)
    op=ap.add_mutually_exclusive_group(required=True)
    op.add_argument("--inputs",action="store_true")
    op.add_argument("--compare",type=pathlib.Path)
    a=ap.parse_args()
    ref=read(a.corpus);assert ref["source_commit"]==PIN
    if a.inputs:
        json.dump(inputs(ref),sys.stdout,indent=2);print()
    else:
        compare(ref,read(a.compare))
        print("Matched all frozen reference decisions, deliveries and controls.")
if __name__=="__main__": main()
