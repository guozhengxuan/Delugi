# Offline Simple-IT comparison against Gemini's frozen references

Gemini's independently frozen manifest has SHA-256 `d36ccf845846401aa5f0aabfd2b3d2af80040aa9ac5a4fc983cf1928ae613b3b`. Each of the mempool and dispersed references identifies six distinct healthy, silent-first-leader, and missing-data histories, including compact and 30-second runs. The reference files, original trials, original signatures and their full logs are inputs. The final build receipt selects the current native verifier used to replay each historical archive.

The two reports cover 44 signed archives, 2,055,619 ordered replica headers, and 94,800 first-seen request observations across replicas. The consumer derives request identities and first-seen flags independently from each historical native binary header, including non-first/duplicate references. It checks each native verifier's stdout and stderr byte for byte against the original files and binds their receipt signatures to the original committee. On correct replicas it also reproduces the frozen common-prefix digests for header sequence, request sequence and header-to-request positions, plus the frozen samples. On missing-data histories it checks all four original signatures, including the withholding sender's separate observation, and matches the frozen recovery evidence. These runs predate decision-journal instrumentation. Signed DECIDE and quorum observation checks apply to the new witness campaigns.

```sh
original=/Users/zhengxuanguo/gitrepo/Delugi
consumer="$PWD/benchmarks/fixtures/counterparts/simple-it"
golden="$PWD/benchmarks/fixtures/counterparts/gemini"
builds="$PWD/results/local/dec4-final-builds"
py="$original/benchmarks/.cache/aliyun-python/bin/python"
out=$(mktemp -d)
for flavor in mempool dispersed; do
  "$py" -B "$consumer/gemini_compare.py" --root "$original" --oracles "$golden" \
    --receipt "$builds/$flavor/build-receipt.json" --variant "simpleit-$flavor" \
    --output "$out/gemini-final-$flavor.json"
  cmp "$out/gemini-final-$flavor.json" "$consumer/gemini-final-$flavor.json"
done
```

Run the commands from the integration worktree. The scripts require Python with PyNaCl and a readable local October corpus. `replay.py` supplies the separate native-byte decoder and the signed archive checker. Build receipts are separate historical artifacts. Use the source verifier on corresponding build inputs when installing the binaries. `gemini-summary.json` pins report and artifact hashes, gives per-profile counts, and identifies the checked missing-data cases.

## Certified bundles

A second replay using `results/local/dec4-certified/{simpleit-mempool,simpleit-dispersed}/build-receipt.json` reproduced all fields above, including the final native executable hashes. Only the build receipt hashes changed. Each new report sits beside the corresponding build receipt as `gemini-historical-acceptance.json`.

| Profile | Certified build receipt SHA-256 | Certified historical replay SHA-256 |
| --- | --- | --- |
| simpleit-mempool | `d5a0309922fc15a6b57538bf710b99d79c63453caf4210546dc1275b0ef5bf48` | `4de231c47d94b968d490622982752ba3ee0e3258c1d9e2ba43def2e1de0c62e9` |
| simpleit-dispersed | `e32a3265651d02e0f8a5c04d4a63c97eecfeabcb96df7c57d429e39a31052360` | `cd3b8f21edd172d6baa92c90b788aeb1f3192c75fcd67263e7c6a6a21e22c2c9` |
