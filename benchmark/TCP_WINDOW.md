# TCP window experiments

Add this optional field inside `node` in a Fabric parameters file, alongside
`transport`. In a compact campaign JSON put the field at the top level.

```json
"tcp_window": {"retain_after_idle": true, "sample_ms": 100}
```

Omit the field for the existing plan and execution behavior. Both keys are
required when present. The setting applies to the whole sweep, including
refinements, Delugi, Raptr, both Simple-IT variants, both Autobahn variants,
Commit Moonshot and Mysticeti-C. The workload hash includes the setting.
Preview with `python3 scripts/run_sweep.py --params PATH` from the repository
or `fab plan --workload-only --params PATH` from benchmark/.

| retain_after_idle | Linux net.ipv4.tcp_slow_start_after_idle |
|---|---|
| true | 0, keep the congestion window after idle |
| false | 1, allow idle decay |
| null | inherit and record the current setting |

`sample_ms` accepts an integer from 20 through 5000. Zero disables socket
sampling while keeping the policy readbacks. For a paired test use identical
sampling, rates, load duration, links and builds. Switch only the boolean.
Linux compares idle time with the connection's retransmission timeout.
This can affect recurring bursts on persistent TCP connections. It leaves the
initial window of new connections, loss recovery, UDP, shaping and consensus
settings alone. A retained window can put a larger burst into a congested path.
See the [Linux TCP sysctl reference](https://docs.kernel.org/networking/ip-sysctl.html#tcp-slow-start-after-idle-boolean).

## Scope and cleanup

The campaign runner controls a Linux network namespace, so the setting
affects **all TCP traffic there**. Use dedicated hosts or isolated containers.
Direct binary invocations outside the campaign do not change the policy.
Local runs and remote cgroup-only hosts are read-only. Start an isolated
Linux container with `--sysctl net.ipv4.tcp_slow_start_after_idle=0` for
retention or `=1` for decay before starting the local sweep. A mismatched
value or unsupported platform fails setup. A loopback proxy that terminates
TCP may acknowledge bytes before the emulated delay. Prefer Linux netem on
the actual TCP path when testing the effect of RTT.

Only dedicated remote hosts may change the live setting. They need root or
noninteractive permission for `/usr/sbin/sysctl -q -w net.ipv4.tcp_slow_start_after_idle=0`
and the corresponding command with 1. No persistent system configuration is
written. The helper holds an exclusive namespace lock, checks the setting on
every host before launching, and checks it during the trial. It restores any
changed value and checks the original before reporting success. It attempts
rollback on errors, EOF, HUP, TERM, INT and an 1800 s helper timeout. A hard
kill or lost host can prevent confirmation. Check the original setting before
reusing a host after an interrupted trial. Use a fresh plan and authorization
when switching policies.

## Reading evidence

The frozen trial `result.json` contains `tcp_window` with the policy, observer
source digest, original/effective/restored sysctl values, host summaries and
bounded traces. The standalone local runner writes `tcp-window.json`. Remote
hosts are in replica order. Within a host, peer index 0 is the first replica
in sorted order after removing self. Loopback has one host and one peer index.
Traces use host-local monotonic microseconds and the included `trace_columns`.
They retain the first 4096 nonempty ticks per host. Summaries cover every
successful tick, including empty ticks, over the runner lifetime from setup
through collection. This can include calibration and drain. These timestamps
cannot be subtracted across hosts.

The sampler reads established TCP sockets via Linux INET_DIAG and TCP_INFO.
It includes local sending state in both directions between advertised peer
IPs, or all 127.0.0.1 pairs locally, excluding TCP port 22. Use an isolated
testbed to avoid unrelated connections. No packets or payloads are captured.
Short connections can fall between ticks. Missing samples yield blank gauges.

Per-trial `summary.csv` includes effective retention (or mixed), interval,
sampled and monitored host counts, omitted trace ticks, socket samples,
mean congestion window in segments, mean for sockets with queued data,
smoothed RTT in ms and peak host transmit queue in bytes. Means weight each
socket at each observed tick once. Queue sizes and outstanding retransmitted
segments are instantaneous gauges. Keep the existing throughput, latency,
coverage and byte counters for the measurement interval.
