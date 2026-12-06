"""Build and check the Mysticeti oracle from its Git objects; never run a candidate here."""
import argparse, hashlib, io, json, os, pathlib, subprocess, tarfile, tempfile

PIN = "96fd83154bb5e168def9a81ee8f3e90e94e46a2e"
CASES = ["healthy", "absent", "indirect-skip", "indirect-commit"]
def digest(data):
    return hashlib.sha256(data).hexdigest()
def run(binary,case):
    raw = subprocess.check_output([str(binary), case]).decode("ascii")
    rows = {"input": {}, "decisions": [], "deliveries": [], "heights": [],
            "wrong_signer_block_hex": None}
    height = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        fields=line.split(" ")
        kind=fields[0]
        if kind=="height":
            height=int(fields[1])
            rows["heights"].append(height)
        elif kind=="input":
            key,ref,block=fields[1:]; rows["input"][key]={"digest":ref,"block_hex":block}
        elif kind=="decision":
            _,h,slot,outcome,route=fields; assert int(h)==height
            rows["decisions"].append([height,slot,outcome,route])
        elif kind=="delivery":
            _,h,anchor,blocks,txs=fields; assert int(h)==height
            rows["deliveries"].append({"height":height,"anchor":anchor,"blocks":blocks.split(","),
                                       "transactions":txs.split(",") if txs else []})
        elif kind=="invalid-signature":
            rows["wrong_signer_block_hex"]=fields[1]
        else:
            raise ValueError("Unexpected upstream driver output: "+line)
    assert rows["heights"]==list(range(1,10)) and rows["wrong_signer_block_hex"]
    return rows

def prepare(repo,scratch):
    archive=subprocess.check_output(["git","-C",str(repo),"archive","--format=tar",PIN])
    root=scratch/"upstream"
    root.mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(root,filter="data")
    core=root/"crates/mysticeti-core/src"
    (core/"review_oracle.rs").write_bytes(pathlib.Path(__file__).with_name("reference_oracle.rs").read_bytes())
    with (core/"lib.rs").open("a") as f:f.write("\n#[doc(hidden)] pub mod review_oracle;\n")
    (core/"bin").mkdir(exist_ok=True)
    (core/"bin/acceptance-oracle.rs").write_text('fn main() { mysticeti_core::review_oracle::run(&std::env::args().nth(1).expect("case")); }\n')
    env=dict(os.environ,CARGO_INCREMENTAL="0",CARGO_PROFILE_DEV_DEBUG="0",CARGO_NET_OFFLINE="true",CARGO_TARGET_DIR=str(scratch/"target"))
    subprocess.run(["cargo","build","--offline","--locked","-j2","-p","mysticeti-core","--bin","acceptance-oracle"],cwd=root,env=env,check=True)
    return scratch/"target/debug/acceptance-oracle"
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("upstream_git",type=pathlib.Path)
    ap.add_argument("--write-new",type=pathlib.Path,help="create previously absent fixtures for initial freeze")
    ap.add_argument("--check",type=pathlib.Path,help="verify an existing frozen JSON")
    args=ap.parse_args()
    if bool(args.write_new)==bool(args.check):ap.error("choose --check or --write-new")
    with tempfile.TemporaryDirectory() as tmp:
        binary=prepare(args.upstream_git,pathlib.Path(tmp))
        cases={case:run(binary,case) for case in CASES}
        repeat={case:run(binary,case) for case in CASES}
        assert cases==repeat
    data={"schema":1,"protocol":"Mysticeti-C","source_commit":PIN,"committee_size":4,
          "stake":[1,1,1,1],"wave_length":3,"leaders_per_round":2,"pipeline":True,"cases":cases}
    raw=(json.dumps(data,indent=2)+"\n").encode()
    if args.write_new:
        with args.write_new.open("xb") as f:f.write(raw)
    elif args.check.read_bytes()!=raw:raise SystemExit("frozen bytes differ")
    print("SHA-256",digest(raw),"bytes",len(raw))
if __name__=="__main__":main()
