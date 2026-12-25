# Eight trials on one 31-validator Aliyun fleet

The [workload](parameters.monitored-n31-eight.example.json) fixes the order
and aggregate rates. Preview from `benchmark/` with the pinned December 17
manuscript at the configured repository path. The preview checks source hashes.

```sh
fab plan --workload-only --params parameters.monitored-n31-eight.example.json --output /tmp/n31-eight-plan.json
```

| Trial | Protocol | Aggregate tx/s | TCP idle window |
|---|---|---:|---|
| 1 | Commit Moonshot | 50,000 | Decay, sample every 100 ms |
| 2 | Commit Moonshot | 50,000 | Retain, sample every 100 ms |
| 3–5 | Raptr | 10,000, 20,000, 50,000 | Host default |
| 6 | Delugi recovery, compact VOTE, original proposals | 100,000 | Host default |
| 7 | Simple-IT Mempool, signature-free | 100,000 | Host default |
| 8 | Threshold Autobahn, fast path off | 100,000 | Host default |

Run each healthy cell once with 25 useful bytes, 30 s admission, up to 5 s
drain, no warmup or refinement, seed 1, observed WAN, zero added delay and
Δ = 2 s. Keep the 1 Gbps cross-region limits and private intra-region routes.
Use seven hosts in Frankfurt and six each in London, Singapore, Tokyo and
Seoul. See [shared bandwidth](SHARED_BANDWIDTH.md) for lease requirements.

`bench.schedule` replaces the Cartesian product. Each entry selects
`protocol`, `rate` and optionally a [TCP policy](TCP_WINDOW.md). The selected
sets must equal `bench.protocols` and `bench.rate`. A paired comparison needs
opposite explicit retention values and equal sampling periods. A policy
applies only to its entry. The guard restores the original setting before
the next trial opens fresh sockets. Omitting the policy inherits
`node.tcp_window` if present. Each cell has its own identity and result.
Reports keep paired treatments separate even when one fails or never runs.
An interruption preserves remaining cells as `not_run`. No automatic retry.

## Cumulative spend

The 55-minute policy is opt-in. Set `monitored_budget` in every regional
lease and the fresh approval to `{"stop_seconds":3300,"stop_fen":33500}`.
For a balanced 31-host fleet `fab init` imports the eight-trial example with
this policy. The 900 s setup limit counts toward the 3,300 s. Preserve the
one-hour lease, 600 s minimum remaining before each trial, and immediate
teardown on completion, failure or stop. The last trial can be skipped if
less than ten minutes remain on the lease. The ¥350 ceiling includes a ¥15
cleanup allowance and remains a soft limit.

Reconcile locally from the archived BSS snapshot and independently checked
fleet histories. Keep the inputs and output private and immutable. For each
snapshot, supply all fleets from oldest to newest, including partial starts.
List each unrelated ECS group separately. For example, a two-attempt series
with one unrelated ECS group uses the following command from `benchmark/`.

```sh
python3 ../scripts/aliyun_reconcile.py --statements "$BILLS" \
  --fleet "$FIRST_GROUP" "$FIRST_PRIVATE" --fleet "$SECOND_GROUP" "$SECOND_PRIVATE" \
  --exclude-ecs "$OTHER_GROUP" --output "$PRIVATE/cumulative-ledger.json"
```

* `overview.json` contains `checked_utc` and the CNY QueryBillOverview
  `rows` for ECS, CDT, EIP and shared bandwidth. Direct EIP and shared
  bandwidth fees must be zero for this allocation method.
* `all-ecs.json` contains `group`, `count` and decimal `cny` per group.
  `cdt-groups.json` contains `fleet`, `region` and decimal `bill_cny` for
  every complete fleet and region, including zero charges. Prepare these
  from itemized bills joined by ECS and shared package IDs. The command
  checks these grouped exports against the overview and closed fleet counts.
  It does not independently rebuild the provider ID joins.
* Each historical private directory supplies `ledger.json`,
  `authorization.json`, `verified-cleanup.json` and, for full fleets,
  `state/monitored-run/end.json`. The ledger preserves file hashes, the
  previous estimate and the gross charges. It rounds up once to integer fen.
  Keep the original lease reservations intact until billing is final.

For a separately approved scheduled continuation, bind the printed
`reconciliation` object (absolute path and SHA-256), `prior_teardown_sha256`,
`prior_setup_fen` equal to `opening_fen`, and `replacement_authorization=true`
in the fresh approval alongside `budget_fen=35000`, `plan_sha256` and
`monitored_budget`. Keep the five equal regional shares on a new single-use
reservation ledger. The live meter adds the carry once, then conservative
compute and traffic including private bytes. The offline `fab monitored
--check-only` validation, supervisor and worker each recheck the bound
evidence. A revised bill needs a new snapshot and a new binding. The
reconciliation itself grants no launch permission.
