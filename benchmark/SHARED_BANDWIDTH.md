# Aliyun shared bandwidth at 500 or 1,000 Mbps per validator

Choose the per-validator public rate with `internet_max_bandwidth_out` in
every regional lease. Fabric imports that rate into `node.egress_mbps`.
All regions, the workload and the provider readbacks must agree. Changing
the rate requires a new workload digest and authorization. The Aliyun
`fab monitored` path checks the configured bandwidth and omits the active
all-peer bandwidth probe. Report this rate as a configured peak. Sustained
throughput and latency under load require separate measurements.
The examples below use 1,000 Mbps unless otherwise stated.

For the 31-host pilot at 500 Mbps, set every lease to 500 and retain
two EIPs per package. The controller orders fifteen 1,000 Mbps packages
and one 500 Mbps singleton in Frankfurt. It verifies each paired EIP's
500 Mbps secondary limit and the singleton's package limit. Intra-region
peers still use private VPC addresses. At this rate the ordinary full-lease
reservation is 225 decimal GB per node-hour.
The pooled monitor keeps the same monetary and time limits.

For an ordinary, fully reserved sweep, the
[50-validator parameters](parameters.shared-1gbps.example.json) select
Delugi recovery with original proposals (`proposal_compression = off`),
default Raptr, Simple-IT with threshold lanes and signature-free ordering,
Commit Moonshot, and threshold Autobahn with its fast path disabled.
Each healthy trial uses 256 useful bytes per transaction, 20 seconds of
load and 15 seconds of drain. Six initial rates and up to three adaptive
rates per protocol give 30 to 45 trials. The observed WAN has no injected
delay. The common 2,000 ms bound remains provisional until measurements
under load support it.

## Five-region placement

Place 10 validators in each of Frankfurt, London, Singapore, Tokyo and
Seoul. Each region uses five 2,000 Mbps shared packages with two EIPs per
package. Confirm the account supports standard BGP, dominant-traffic billing,
the required package count and the per-EIP limit in each region. Also check
zonal quota and availability for ten `ecs.g9i.xlarge` instances, the regional
VPC, vSwitch, image and a matching SSH key pair under the configured name.
An offline plan cannot establish availability or account eligibility.

Set `LOOM` to the absolute path of a private copy of Loom's settings outside
Git. Before moving the copy, resolve `key.path` and `key.accesskey` against
the original settings directory and store the absolute paths. Keep the key
files in place. Set `instances.regions` in the copy to
`["eu-central-1", "eu-west-1", "ap-southeast-1", "ap-northeast-1", "ap-northeast-2"]`.
Use the same copy for the account check and offline import.

## Check the account without provisioning

Use the Python environment from [requirements.txt](requirements.txt).
From the repository root, the following read-only check uses the credential
path referenced by Loom. It prints counts and quota metadata only.

```sh
python3 scripts/alibaba_bandwidth_quotas.py \
  --settings "$LOOM" \
  --region eu-central-1=10 --region eu-west-1=10 \
  --region ap-southeast-1=10 --region ap-northeast-1=10 --region ap-northeast-2=10
```

For the four-region fallback, use a separate settings copy and lease set
covering Frankfurt, London, Singapore and Seoul. The original placement
uses 26 packages across these four regions.

```sh
python3 scripts/alibaba_bandwidth_quotas.py \
  --settings "$LOOM" \
  --region eu-central-1=13 --region eu-west-1=13 \
  --region ap-southeast-1=12 --region ap-northeast-2=12
```

After a quota increase, the individual EIP record and the quota list can
disagree. The controller uses the smaller limit and larger usage count
from the two responses to check free addresses before spending.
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
expiry, price and authorization fields. The example covers 10 Tokyo
validators for one hour. It contains no authorization to spend.

```json
{
  "profile": "configured-evaluation-v1",
  "region": "ap-northeast-1",
  "maximum_instances": 10,
  "lifetime_hours": 1,
  "internet_charge_type": "PayByDominantTraffic",
  "internet_max_bandwidth_out": 1000,
  "shared_bandwidth": {
    "eips_per_package": 2,
    "cny_per_gb": 0.70,
    "traffic_budget_cny": 3150
  }
}
```

### Five-region traffic budget

| Region | Validators / EIPs | Packages | Planning floor in CNY/GB | Traffic reserve per hour in CNY |
| --- | ---: | ---: | ---: | ---: |
| Frankfurt | 10 | 5 | 0.50 | 2,250 |
| London | 10 | 5 | 0.50 | 2,250 |
| Singapore | 10 | 5 | 0.75 | 3,375 |
| Tokyo | 10 | 5 | 0.70 | 3,150 |
| Seoul | 10 | 5 | 0.80 | 3,600 |
| Total | 50 | 25 | | 14,625 |

### Four-region fallback traffic budget

| Region | Validators / EIPs | Packages | Planning floor in CNY/GB | Traffic reserve per hour in CNY |
| --- | ---: | ---: | ---: | ---: |
| Frankfurt | 13 | 7 | 0.50 | 2,925 |
| London | 13 | 7 | 0.50 | 2,925 |
| Singapore | 12 | 6 | 0.75 | 4,050 |
| Seoul | 12 | 6 | 0.80 | 4,320 |
| Total | 50 | 26 | | 14,220 |

### Budget and offline planning for either placement

Aliyun [meters the larger direction per package](https://help.aliyun.com/zh/internet-shared-bandwidth/product-overview/pay-by-dominant-data-transfer).
Use the higher of the reviewed account price and the planning floor. Reserve
450 decimal GB per validator-hour over the full lease, including setup,
collection and drain. Multiply the last column by the lease duration
and add the separately authorized compute, disk and margin budgets. This is
a conservative reservation. Actual usage, CDT terms, EIP charges and time
until confirmed deletion determine the bill. The ledger cannot enforce a
provider-side spending limit. Leave time for Linux setup, publication, startup,
evidence transfer, retries and teardown beyond the trial windows. Estimate
the bytes to download from **all** replicas, including journals and traces.
Use the full expected transfer in the monitored budget projections.

### Monitored 50-host diagnostic

The same pooled monitor supports a [31-host pilot](parameters.monitored-n31.example.json).
Use that filename in the workload preview for this pilot and generate a fresh
authorization for its own digest. Place seven hosts in Frankfurt and six
each in London, Singapore, Tokyo and Seoul. The odd host uses a dedicated
1 Gbps package, bringing the total to 16 packages for 31 addresses. The
monitor requires one region of seven and four of six, in any order.
The pilot uses five healthy trials at 2,000 aggregate tx/s, 25 useful bytes,
30 s of load and up to 5 s of drain. Simple-IT uses signature-free dissemination
and ordering. Autobahn uses threshold signatures with its fast path off.
The monitored path runs a fixed grid of healthy trials with a five-second
adaptive drain. Choose any further rates after local verification, using
a new authorization for a new fleet.

The [eight-trial 31-host continuation](ALIYUN_EIGHT.md) has its own
55-minute policy and reconciled carry-in. Both require a fresh binding.
The original 31-host pilot and the 50-host profile retain their 40-minute clocks.

This is a **soft ¥350 campaign budget**. It requires explicit authorization
for one fresh five-region fleet. Ordinary launches retain the full-rate
reservation. Use the [diagnostic workload](parameters.monitored-n50.example.json)
and [stage analysis](SWEEPS.md#replica-local-latency-decomposition). Prepare
the Linux release artifacts separately, outside the paid test window.

Run `fab plan --workload-only --params parameters.monitored-n50.example.json --refine-points 0`
from `benchmark/` and copy the resulting plan digest into a private
authorization file. Its full contents have this form.

```json
{
  "plan_sha256": "<approved workload SHA-256>",
  "budget_fen": 35000,
  "monitored_budget": {"stop_seconds": 2400, "stop_fen": 33500}
}
```

Use `campaign_budget.digest(authorization)` on the decoded JSON and
`campaign_budget.Ledger(path).initialize(35000, digest)` once for the new ledger.
Bind all five lease plans to the same `campaign_budget.path` and
`campaign_budget.authorization_sha256`. Each plan also needs the exact
`monitored_budget` object above. For 50 hosts allocate ten per region.
Use 4-vCPU, 16 GiB `ecs.g9i.xlarge` hosts with 200 GiB disks for one hour, up to two EIPs
per package, 1 Gbps per EIP. Use the reviewed regional CNY/GB rates, a
per-host hourly quote of at most ¥1.85 including disk, `cost_margin_cny` of
at least 0.50, `budget_cny=19` and `shared_bandwidth.traffic_budget_cny=51`.
These two ledger shares reserve ¥70 per region. The live meter pools the
entire ¥350 across compute and traffic.

For a **separately authorized** replacement after a verified teardown, bind
a fresh ledger to the new authorization. Include `replacement_authorization`
set to true, `prior_teardown_sha256` identifying the deletion audit and
`prior_setup_fen` covering the earlier attempt. Regional shares still lock
the full envelope. The live meter adds the reserve to every estimate,
including trial admission checks. For example, a ¥25 reserve leaves a ¥310
stop for the new fleet within the combined ¥335 stop. This never retries a
failed deployment automatically.

`fab init` for these plans selects the diagnostic parameters, a 600 s
minimum remaining lease guard and a separate, unused `monitored-run` state
directory. Validate the budget and workload **offline** before any launch.
Use the same overrides for planning, checking and execution.

```sh
fab monitored --check-only --settings "$WORK/settings.json" \
  --params "$WORK/parameters.json" --refine-points 0 --authorization "$WORK/authorization.json"
```

The check leaves the run directory unused. It does not check live availability,
artifacts or SSH connectivity. Removing `--check-only` starts a paid campaign
and requires a separate decision to deploy. The supervisor checks artifacts,
the controller address, quotes and quotas before the associated provisioning
steps. The only run name is `sweep`. The meter assumes no CDT credit.

After the aggregate budget and quota checks, the controller dispatches
all five regions in parallel. Each region uses its own lease, client tokens
and acquisition calls. Each reservation is recorded in the shared ledger
before dispatching its paid request. A failed setup cancels further
allocations and rolls back the owned fleet. A provider call that has
already started can still incur charges.

Each region joins the meter as soon as its SSH keys are authenticated.
The supervisor checks a new physical NIC sample from the entire enrolled
set, including the joining region, before allowing its package installation.
Installation can overlap the other regions' acquisition. Replica IDs and
regional prices always follow the planned placement. Read `traffic.jsonl`
by the explicit `replica` field because sessions appear in enrollment order.
All sessions must provide a verified sample within 900 s, and peer access
remains closed until the whole fleet has joined. This setup window is part of the total
campaign limit. The 600 s remaining-lease guard applies separately. A late
authentication response after cancellation cannot open another enrollment
gate. On this fresh Ubuntu fleet, network setup also asks apt to bring the
installed Python minor version and its standard library up to date. Fabric
then copies the executable and standard library, including compiled extensions,
to a fresh private directory under `/opt` on each disposable host. Each copy
must report its own prefix and load its own modules. Fabric records path,
package revision and SHA-256 digests of the executable and library files
in `python-installed.json`. Library hashes exclude generated bytecode caches.
Only a matching set of receipts for the entire fleet can switch the benchmark inventory to
the private interpreter. Existing NIC meter sessions stay connected.

Aliyun runs the package index refresh and dependency installation as
separate SSH commands under the same installation deadline. APT waits up
to 120 seconds for the dpkg lock. Only explicit package-lock errors can
retry the failed phase. Index refresh has up to six retries after waits of
3, 6, 12, 24, 30 and 30 seconds. Installation can retry once after five
seconds. Authentication errors, incomplete index refreshes and ambiguous
failures stop setup. The controller never removes a lock or disables updates.

Each testbed retains `package-install/<replica>.json` on the controller.
Inspect the phase, attempt number, exit code, elapsed time, failure category
and lock path. Standard error is represented by its length and SHA-256 to
avoid retaining sensitive repository or SSH details. A failed host stops
the fleet before the Python check or peer access.

During publication, Fabric records `python-before-wan.json` and compares
all private copies with the installation receipts. Normal OS updates
can continue. Replacing the system Python no longer replaces the benchmark
interpreter. The launcher still verifies its declared executable on each
host. System shared libraries remain host-managed. The private copies are
removed with the system disks.

Fabric sends a verified copy of each distinct release to one host per
region. The other hosts retrieve it through their regional private tunnels
and check the expected digest. Delugi and Raptr reuse the common release.
After each trial the controller retrieves the required evidence from every
replica, checks transfer integrity and process isolation, and seals the
capture. After the last transfer it releases the fleet. The controller
checks the bound leases for closure before running output verification,
reduction and plotting locally. A capture alone establishes no performance
result. An interrupted transfer cannot establish a completed trial.

The estimate charges all machines from startup for at least 120 s.
It uses the larger physical RX or TX delta per host and interval at its
regional rate, counting both directions on first contact and across hourly
boundaries. This includes private traffic that may be free. Read
`spend.json` for the combined estimate and `traffic.jsonl` for physical
counters. The latter also contains a separate legacy RX-plus-TX estimate.

At ¥335 estimated cost or the bound deadline (40 minutes by default,
55 for the extended 31-host policy), whichever comes first,
the supervisor cancels work and requests teardown. Stale or invalid telemetry,
lost supervision and interruptions also stop work. It never replaces a fleet.
Check `stop.json` on early termination, `end.json` and the regional lease
records for cleanup. Reconcile delayed charges after deletion. Hosts that
never reported, teardown traffic, sampling delay or failed cleanup can exhaust
the ¥15 reserve. A provider bill above ¥350 remains possible.

### Monitored four-host diagnostic

The Python entry point `bench.monitored.supervise(settings, params, authorization)`
supports a distinct, explicitly authorized **soft** budget for a single four-host
diagnostic. Ordinary Fabric launches still require the full-rate reservation.
The diagnostic uses a fresh state directory, one 1,000 Mbps package and one
EIP in each of four regions, an observed WAN overlay and `keep_alive=false`.
It checks the direct public IPv4 through two HTTPS services before spending.
An HTTP proxy can otherwise give the wrong address for the SSH /32 rule.
The controller requires a direct SSH route and the same source IPv4 for
both services and the hosts.

The reviewed policy is `monitored_budget={"stop_bytes":30000000000,"stop_seconds":3300}`
with a one-hour lease, 5,000 fen in total and four equal reservations.
Bind the authorization digest to the plan, policy and fresh aggregate ledger.
The parent starts a dedicated worker and checks physical Linux NIC counters
over four authenticated SSH sessions before opening peer access. Each sample
includes inbound and outbound traffic since boot. The cost estimate uses
80 fen per decimal GB plus elapsed host and disk quotes. A lost measurement,
counter reset, missed heartbeat or either stop threshold triggers cleanup.
The controller starts regional teardown concurrently, before plotting.
Check the owned resource IDs after release, including disks, EIPs and
packages. The provider ECS deadline alone covers only the instances.

The diagnostic never automatically replaces a fleet. A separately authorized
replacement after a failed setup preserves the original deadline, records
the prior teardown digest, sets aside 500 fen for the earlier attempt and
uses a fresh 4,500-fen ledger. Preserve the original ledger for reconciliation.
The setup reserve is an estimate. Delayed billing, lost telemetry or failed
cleanup can lead to charges above the target. Never use this mode for a
guaranteed spending ceiling.

To import reviewed leases and resolve the plan offline, set `WORK` to a fresh
absolute private directory for each placement. Set `LEASES` to the comma-separated
absolute paths of the matching regional leases. Retain the regional placement
with the workload plan. The workload digest alone does not identify the regions.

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
2. Fabric keeps each validator's WireGuard address and public SSH endpoint.
   For every protocol on a managed overlay, peers in the same region use
   private VPC addresses for the tunnel. Other regions use EIPs. A validator
   in the five-region placement has nine private and 40 public peers.
   Only public paths consume the configured EIP bandwidth. Both use the
   instance NIC. The observed WAN profile adds no Linux rate limiter.

   Each region must use one VPC. Fabric checks the ECS instance IDs, VPC,
   running status, public endpoints and private IPv4 addresses before opening
   the overlay UDP port to the exact peer /32 sources. A private address must
   be RFC1918, outside the overlay subnet and unique within its region.
   Separate regions can reuse a private range. Missing or changed addresses
   stop setup or reuse. The testbed's private `overlay.json` records the
   selected endpoint for each directed pair. Existing all-public testbeds
   must be retired before using this configuration. External inventories
   keep their operator-managed routing.
3. The active WAN qualification in this step and step 4 applies to
   **ordinary `fab remote` sweeps** with a configured bandwidth test.
   Monitored Aliyun sweeps skip these two steps. For 50 hosts, workers
   simultaneously send on all 2,450 directed TCP paths. The defaults in
   `testbeds["50"].bandwidth_test` use overlay port 19661, `warmup_s=2`,
   `measure_s=5` and `minimum_percent=80`. At most 43.75 GB of application
   payload is offered across all senders including warmup. On a mixed mesh,
   a sender with local peers splits its probe allowance 99% across regions
   and 1% within the region. This split only applies to the probe. For 50
   nodes that gives 43.3125 GB public and 0.4375 GB private before framing.
   Each validator must average at least 800 Mbps of delivered cross-region
   data in each direction with no empty public second. Each of the 450
   private and 2,000 public streams must deliver measured data and reconcile
   its byte counts. The report separates private bytes and rates. On a
   single-region mesh the check measures only local connectivity. On an
   all-public mesh it measures all public flows. The 1,000 Mbps peak
   is a configured limit, with no guarantee of sustained throughput.
   With four validators the same one-time check offers at most
   4 × 1 Gbit/s × 7 s ÷ 8 = 3.5 GB across the fleet. A short diagnostic
   can use `warmup_s=1` and `measure_s=3` in
   `testbeds["4"].bandwidth_test` for a 2 GB ceiling. The shorter check is
   more sensitive to TCP startup and transient WAN variation. Keep the
   threshold and check duration consistent across compared fleets.
4. A failed check stops trials. The campaign stores the report under
   `network/` and checks its digest on resume and export. An interrupted
   probe triggers cleanup without replaying metered traffic. The controller
   binds cleanup to the original testbed directory.
5. Shared leases default to `keep_alive=false`. ECS expiration alone leaves
   separate EIPs and packages to reconcile. After a failed teardown, inspect
   the private ledgers and use the existing [owned resource cleanup](SWEEPS.md)
   on the same saved testbed. Keep the ledgers until deletion and billing
   reconciliation are confirmed. Stopping instances is insufficient.
