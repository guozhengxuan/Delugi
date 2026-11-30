# Communication and authentication per opportunity

The composed core at revision `21203a1` generated **one leader REPORT and one OBS per correct validator** at each sampled successful opportunity in the four- and seven-validator runs. The leader consumed its own OBS locally. The frozen pools contained three and five distinct signatures respectively. All data were held before the first REPORT. Each of the *n* producers published one batch per height with one 64-byte application transaction. [Executable witness](../../../core/delugi/tests/communication_costs.rs) · [Measurements](communication.json)

| Validators | Producer height | Opportunity | REPORT + OBS bytes | Descriptor copies | Witness copies | Ordering control | Total metadata bytes | New useful bytes |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1 | 1 | 5,592 | 18,120 | 10,500 | 10,647 | 44,859 | 256 |
| 4 | 7 | 1 | 5,592 | 18,120 | 10,500 | 10,647 | 44,859 | 1,792 |
| 4 | 31 | 1 | 6,360 | 18,120 | 13,572 | 10,647 | 48,699 | 7,936 |
| 7 | 1 | 1 | 17,520 | 100,608 | 54,288 | 35,946 | 208,362 | 448 |
| 7 | 7 | 1 | 17,520 | 100,608 | 54,288 | 35,946 | 208,362 | 3,136 |
| 7 | 31 | 1 | 20,208 | 100,608 | 70,416 | 35,946 | 227,178 | 13,888 |

The metadata total sums native serialized protocol messages across nonself recipients, before TCP framing. Metadata includes REPORT, OBS, PROG, PROPOSE, VOTE, CER, HISTORY3 and CLOSED. Every row charges PROG, PROPOSE, VOTE and CER to their own round, REPORT and OBS to their named opportunity, and HISTORY3(*h*) and CLOSED(*h*) to *h* + 3. Multicast to *n* validators costs *n* − 1 wire copies. Unicast costs one when sent to another validator. The input constructor uses all-current evidence throughout.

The witness re-verifies the leader request, all signed observations, and the full proposal including Q. It re-encodes every sampled PROPOSE and VOTE, comparing each full encoded length with every outgoing copy. Clearing the two vectors from PROPOSE removes exactly |*x*| + |π| bytes. VOTE contains a signed statement, the signed header, and the exact descriptor *x*. Clearing its value removes exactly |*x*| bytes. The header carries a hash commitment to π. The ledger therefore charges π once per PROPOSE recipient. Ordering control contains the remaining serialized ordering fields, headers, signatures and history. REPORT and OBS bytes are independently re-encoded and summed.

In round 6 at height 7, the authenticated round-1 base yielded **74,652** metadata bytes at four validators and **295,614** at seven. All selected batches had already materialized, so the new useful output was zero. A silent first leader at four validators generated zero REPORT and OBS signatures and **1,413** bytes of PROG traffic for opportunity 1. The JSON retains absolute costs for all three zero-output cases. It records serialized batch payloads once per exact delivered batch and useful transaction bytes once per unique request. The workload-wide batch multicast payload is reported separately and has the workload as its denominator.

These finite runs illustrate concrete encodings and fan-out behind the manuscript’s bounds. They sample healthy and silent executions, full data custody, two committee sizes and three heights. The asymptotic bound comes from the proof. Cryptographic CPU time, transport overhead, and FETCH/DATA repair require separate measurements.

From the repository root, set the output path and run the fixture with the locked dependencies.

```sh
DELUGI_COMMUNICATION_REPORT=/tmp/delugi-communication.json cargo test --locked --offline -p delugi-core --test communication_costs
```
