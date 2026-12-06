"""Compile the read-only paper-rule driver against the selected native Moonshot library."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--checkout",type=Path,required=True)
p.add_argument("--cargo-home",type=Path)
p.add_argument("--toolchain",default="stable")
p.add_argument("--output",type=Path,required=True)
args=p.parse_args()
root=args.checkout.resolve()
source=root/"core/moonshot"
env=dict(os.environ,CARGO_NET_OFFLINE="true",CARGO_INCREMENTAL="0")
if args.cargo_home: env["CARGO_HOME"]=str(args.cargo_home.resolve(strict=True))
with tempfile.TemporaryDirectory(prefix="commit-moonshot-paper-rules-") as scratch:
    tmp=Path(scratch).resolve()
    if tmp==root or root in tmp.parents:raise ValueError("set TMPDIR outside the checkout")
    target=tmp/"target"
    t="+"+args.toolchain
    subprocess.run(["cargo",t,"build","--offline","--locked","--manifest-path",source/"Cargo.toml","--lib","--target-dir",target],env=env,check=True)
    deps=target/"debug/deps"
    library,=deps.glob("libdelugi_moonshot-*.rlib")
    proc=tmp/"rule-probes"
    subprocess.run(["rustc",t,"--edition","2021",HERE/"moonshot_rules.rs","--extern",f"delugi_moonshot={library}",
                    "-L",f"dependency={deps}","-o",proc],env=env,check=True)
    run=subprocess.run([proc],text=True,capture_output=True,check=True)
    rows=run.stdout.splitlines()
    assert rows==[f"paper-rule {n} passed" for n in range(1,5)]
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
out={"results":rows,"native_consensus_sha256":sha(source/"src/consensus.rs"),"native_types_sha256":sha(source/"src/types.rs"),
     "test_source_sha256":sha(HERE/"moonshot_rules.rs"),"compiler":subprocess.check_output(["rustc",t,"--version"],text=True).strip()}
args.output.write_text(json.dumps(out,indent=2)+"\n");print(run.stdout,end="")
