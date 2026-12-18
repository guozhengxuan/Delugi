# Aliyun shared bandwidth at 1 Gbps per validator

The [50-validator parameters](parameters.shared-1gbps.example.json) select
Delugi recovery with original proposals (`proposal_compression = off`),
default Raptr, Simple-IT with threshold lanes and signature-free ordering,
Commit Moonshot, and threshold Autobahn with its fast path disabled.
Each healthy trial uses 256 useful bytes per transaction, 20 seconds of
load and 15 seconds of drain. Six initial rates and up to three adaptive
rates per protocol give 30 to 45 trials. The observed WAN has no injected
delay. The common 2,000 ms bound remains provisional until measurements
under load support it.

## Check the account without provisioning

Use the Python environment from [requirements.txt](requirements.txt).
From the repository root, the following read-only check uses the credential
path referenced by Loom. It prints counts and quota metadata only.

```sh
python3 scripts/alibaba_bandwidth_quotas.py \
  --settings "$HOME/gitrepo/Loom/benchmark/settings.json" \
  --region eu-central-1=13 --region eu-west-1=13 \
  --region ap-southeast-1=12 --region ap-northeast-2=12
```

Exit 0 means the checked limits fit, 2 means a quota blocks the plan and 1
means the account check failed. The checker never requests an increase.
Check the [account EIP quota](https://help.aliyun.com/zh/eip/eip-quotas/)
against all regions combined. Quota Center reports EIPs per package.
Aliyun separately publishes a [default of 10 dominant-traffic packages per
region](https://help.aliyun.com/zh/internet-shared-bandwidth/product-overview/limits).
The report marks this regional count as unverified. Confirm account eligibility,
regional stock and pricing before authorizing provision.

## Private lease inputs

Keep one reviewed `configured-evaluation-v1` lease per region in private
storage, all with the same Loom account and campaign budget ledger.
Use the following fields in addition to the existing ECS, placement, SSH,
expiry, price and authorization fields. The example covers 13 Frankfurt
validators for one hour. It contains no authorization to spend.

```json
{
  "profile": "configured-evaluation-v1",
  "region": "eu-central-1",
  "maximum_instances": 13,
  "lifetime_hours": 1,
  "internet_charge_type": "PayByDominantTraffic",
  "internet_max_bandwidth_out": 1000,
  "shared_bandwidth": {
    "eips_per_package": 2,
    "cny_per_gb": 0.50,
    "traffic_budget_cny": 2925
  }
}
```

| Region | Validators / EIPs | Packages | Planning floor in CNY/GB | Traffic reserve per hour in CNY |
| --- | ---: | ---: | ---: | ---: |
| Frankfurt | 13 | 7 | 0.50 | 2,925 |
| London | 13 | 7 | 0.50 | 2,925 |
| Singapore | 12 | 6 | 0.75 | 4,050 |
| Seoul | 12 | 6 | 0.80 | 4,320 |
| Total | 50 | 26 | | 14,220 |

Aliyun [meters the larger direction per package](https://help.aliyun.com/zh/internet-shared-bandwidth/product-overview/pay-by-dominant-data-transfer).
Use the higher of the reviewed account price and the planning floor. Reserve
450 decimal GB per validator-hour over the full lease, including setup,
probe, collection and drain. Multiply the last column by the lease duration
and add the separately authorized compute, disk and margin budgets. This is
a conservative reservation. Actual usage, CDT terms, EIP charges and time
until confirmed deletion determine the bill. The ledger cannot enforce a
provider-side spending limit. Leave time for Linux setup, publication, startup,
verification, retries and teardown beyond the trial windows.

To import reviewed leases and resolve the plan offline, use a fresh private
directory and the comma-separated absolute lease paths in `LEASES`.

```sh
cd benchmark
fab init --directory "$WORK" --loom "$LOOM" --lease-plans "$LEASES"
fab plan --settings "$WORK/settings.json" --params "$WORK/parameters.json" --output "$WORK/plan.json"
```

## What happens during a separately authorized run

1. The Fabric controller checks aggregate budget and quotas before regional
   launches. Each ECS has zero built-in public bandwidth and one directly
   attached BGP EIP. Pairs share a [2,000 Mbps package](https://help.aliyun.com/zh/internet-shared-bandwidth/developer-reference/api-vpc-2016-04-28-createcommonbandwidthpackage-brandwidths).
   An odd last node gets a 1,000 Mbps package. Paired nodes require Aliyun's
   [per-EIP limit API in public preview](https://help.aliyun.com/zh/internet-shared-bandwidth/developer-reference/api-vpc-2016-04-28-modifycommonbandwidthpackageipbandwidth-brandwidths).
   If the 1,000 Mbps limit cannot be read back, setup fails. There is no
   fallback to an uncapped pair or to fixed public bandwidth.
2. All validators communicate over the WireGuard overlay. The Linux traffic
   shaper supports the 147 remote endpoints of three-channel protocols at
   n=50. Data and TCP acknowledgements share the validator's aggregate limit.
3. Before the first trial on each acquired fleet, workers simultaneously send
   on all 2,450 directed TCP paths. The defaults in
   `testbeds["50"].bandwidth_test` use overlay port 19661, `warmup_s=2`,
   `measure_s=5` and `minimum_percent=80`. At most 43.75 GB of application
   payload is offered across all senders including warmup. Tunnel, TCP and
   control traffic also consume bandwidth. Each validator must average at
   least 800 Mbps of delivered application data in each direction with no
   empty aggregate second. Every stream must deliver data and reconcile
   its byte counts. This measures aggregate goodput. The 1,000 Mbps peak
   is a configured limit, with no guarantee of sustained throughput.
4. A failed check stops trials. The campaign stores the report under
   `network/` and checks its digest on resume and export. An interrupted
   probe triggers cleanup without replaying metered traffic. The controller
   binds cleanup to the original testbed directory.
5. Shared leases default to `keep_alive=false`. ECS expiration alone leaves
   separate EIPs and packages to reconcile. After a failed teardown, inspect
   the private ledgers and use the existing [owned resource cleanup](SWEEPS.md)
   on the same saved testbed. Keep the ledgers until deletion and billing
   reconciliation are confirmed. Stopping instances is insufficient.
