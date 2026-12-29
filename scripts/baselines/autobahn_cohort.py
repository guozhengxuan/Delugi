#!/usr/bin/env python3
"""Independent Autobahn application ingress and contiguous payload materializer.

Native primary/worker observers expose ordered headers and locally retained batch
bytes. This process verifies the native SHA512 batch digest and application
identity before output; missing payload blocks its entire later output prefix.
It never fetches or fabricates a missing native batch.
"""
from __future__ import annotations
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import tempfile
import threading
import time
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import native_receipts


_MAGIC = b"\x01" + b"\0" * 7 + b"DLGCOH01"
_PATTERN = bytes(range(251))
_BODIES = _PATTERN * 18  # Covers every starting offset and up to 4 KiB.


def _body(origin, sequence, size):
    start = (origin + sequence) % 251
    end = start + size
    data = _BODIES if end <= len(_BODIES) else _PATTERN * ((end + 250) // 251)
    return data[start:end]


def application_payload(origin, sequence, useful_bytes):
    return _MAGIC + struct.pack("<QQQ", origin, sequence, useful_bytes) + _body(origin, sequence, useful_bytes)


def request_identity(payload):
    if len(payload) < 40 or not payload.startswith(_MAGIC):
        raise ValueError("native output lacks authenticated workload identity")
    origin, sequence, useful = struct.unpack_from("<QQQ", payload, 16)
    if useful != len(payload)-40:
        raise ValueError("native output content size differs from finite workload")
    if payload[40:] != _body(origin, sequence, useful):
        raise ValueError("native output content differs from finite workload")
    return origin, sequence, useful, f"{origin}:{sequence}:{hashlib.blake2b(payload[8:]).digest()[:32].hex()}"


def decode_batch(raw, digest):
    if hashlib.sha512(raw).digest()[:32].hex() != digest:
        raise ValueError("local native batch digest verification failed")
    if len(raw) < 12 or struct.unpack_from("<I", raw)[0] != 0:
        raise ValueError("native worker object is not the original bincode Batch variant")
    count = struct.unpack_from("<Q", raw, 4)[0]
    if count > (len(raw)-12)//8:
        raise ValueError("native batch count exceeds available bytes")
    cursor, transactions = 12, []
    for _ in range(count):
        if cursor+8 > len(raw): raise ValueError("truncated native transaction length")
        size = struct.unpack_from("<Q", raw, cursor)[0]; cursor += 8
        if size > len(raw)-cursor: raise ValueError("truncated native transaction payload")
        transactions.append(raw[cursor:cursor+size]); cursor += size
    if cursor != len(raw): raise ValueError("extra bytes in native batch")
    return transactions


def canonical_slot(headers, previous):
    """Topological within-slot zipper; never sorts across committed slots.

    Native validation supplies complete per-lane ancestor histories. The
    application's order must be deterministic although the artifact's unused
    upcall iterates HashMap proposals. Validate per-lane parent continuity too.
    """
    ordered=sorted(headers,key=lambda h:(h["height"],h["author"],h["header_id"]))
    next_previous=dict(previous)
    seen=set()
    for header in ordered:
        key=header["header_id"]
        if key in seen:raise ValueError("duplicate native header in completed slot")
        seen.add(key)
        prior=next_previous.get(header["author"])
        if prior is None:
            if header["height"]!=1:raise ValueError("native lane history does not begin at genesis successor")
        elif header["height"]<=prior["height"] or header["parent_id"]!=prior["header_id"]:
            raise ValueError("native committed lane history lacks topological parent continuity")
        next_previous[header["author"]]=header
    previous.clear();previous.update(next_previous)
    return ordered


def primary_roles(path, epoch_ns, deadline, cutoff_us=None):
    """The primary's periodic IO snapshot can precede the final SIGSTOP."""
    if not path.is_file():
        return {}
    snapshot = json.loads(path.read_bytes())
    if "role_timing" not in snapshot:
        return {}  # Historical native binary.
    if snapshot["role_epoch_ns"] != epoch_ns or snapshot["role_deadline_us"] != deadline:
        raise ValueError("Autobahn primary timing is from a different observation window")
    at = snapshot["observed_us"]
    if type(at) is not int or at < 0:
        raise ValueError("invalid Autobahn primary timing cutoff")
    # The primary stops accepting observations at the deadline even if a
    # final IO update happens later. Report the actual sampled coverage.
    limit = deadline
    if cutoff_us is not None:
        deadline = min(deadline, cutoff_us)
    cutoff = min(at, deadline)
    if deadline - cutoff > min(100_000, deadline // 10):
        return {"role_timing_unavailable": "stale_snapshot"}
    return {"role_timing": snapshot["role_timing"],
            "role_timing_window_us": {"observed": cutoff, "deadline": deadline},
            **({"role_drain_limit_us": limit} if deadline < limit else {})}


def origin_stages(ledger, protocol, origin, run_id):
    """Join first executed batches to exact, locally observed consensus cuts."""
    from stage_summary import OriginStages
    if ledger["cohort_observer"] != "full":
        raise ValueError("Autobahn stage analysis requires full origin times")
    stages = OriginStages(protocol, origin, run_id)
    # A recovered header can mention a previously executed digest. Never
    # reassign an output to a later header, even if its timestamps are richer.
    cuts = {}
    for header in ledger["native_ordered_headers"]:
        for digest in header["batches"]:
            cuts.setdefault(digest, (header.get("accepted_us"), header.get("committed_us")))
    seals = {row["exact_batch_id"]: row.get("sealed_us") for row in ledger["batches"]}
    own = {}
    for tx in ledger["outputs"]:
        if tx["origin"] == origin:
            if tx["request_id"] in own:
                raise ValueError("duplicate Autobahn origin output")
            own[tx["request_id"]] = tx
    materializer = ledger.get("materializer", {})
    timing = materializer.get("batches", {})
    # Count only observations covered by the common four-stage report. Native
    # readiness is the worker's post-Store timestamp, before file publication.
    # Pickup therefore includes file publication, polling and earlier work.
    # The intervals describe remaining waits, not additive CPU service times.
    split = dict(covered=0, slot_delivery_us=0, prefix_payload_wait_us=0,
                 journal_pickup_us=0, batch_validation_us=0, ordered_output_us=0)
    for row in ledger["requests"]:
        if row["origin"] != origin:
            raise ValueError("foreign request in Autobahn origin ledger")
        tx = own.pop(row["request_id"], None)
        output = row["materialized_us"]
        if (tx is None) != (output is None) or (tx and
                (tx["sequence"], tx["materialized_us"]) != (row["sequence"], output)):
            raise ValueError("Autobahn origin materialization differs from output")
        if not ledger["window_start_us"] <= row["scheduled_us"] < ledger["window_end_us"]:
            continue
        digest = tx["exact_batch_id"] if tx else None
        # The worker's local Store read can lag ordering and must never
        # substitute for the seal at the origin, before batch broadcast.
        prior = stages.count["covered"]
        stages.add(row["admitted_us"], output,
                   [seals.get(digest), *cuts.get(digest, (None, None))])
        if stages.count["covered"] != prior and digest in timing:
            commit = cuts[digest][1]
            slot, payload, pickup, verified = timing[digest]
            if slot is None or not commit <= slot <= payload <= pickup <= verified <= output:
                continue
            split["covered"] += 1
            split["slot_delivery_us"] += slot - commit
            split["prefix_payload_wait_us"] += payload - slot
            split["journal_pickup_us"] += pickup - payload
            split["batch_validation_us"] += verified - pickup
            split["ordered_output_us"] += output - verified
    if own:
        raise ValueError("Autobahn output absent from request schedule")
    report = stages.report()
    if materializer:
        report["materializer"] = dict(schema="autobahn-materializer-v1", **split,
            **{k: v for k, v in materializer.items() if k != "batches"})
    return report


class OutputJournal:
    """Bound the full observer's live output rows while retaining every ordinal.

    The origin timing join only needs the submitting replica's rows. Store
    the complete stream, including other origins, in ledger order in a
    private temporary file. No identities are reconstructed at freeze time.
    """
    PAGE = 1024

    def __init__(self, stream):
        self.stream = stream
        self.pending = []
        self.count = 0

    def append(self, output):
        if output["output_index"] != self.count:
            raise ValueError("noncontiguous Autobahn output journal")
        self.pending.append(output)
        self.count += 1
        if len(self.pending) == self.PAGE:
            self.flush()

    def flush(self):
        if not self.pending:
            return
        if self.count > len(self.pending):
            self.stream.write(",")
        self.stream.write(json.dumps(self.pending, separators=(",", ":"))[1:-1])
        self.pending.clear()

    def copy_to(self, out, expected):
        if self.count != expected:
            raise ValueError("Autobahn output journal differs from materialized count")
        self.flush()
        self.stream.seek(0)
        shutil.copyfileobj(self.stream, out, length=256 * 1024)


def write_ledger(path, ledger, output_journal=None):
    """Cap temporary serialization memory without changing any ledger rows."""
    with path.open("w", encoding="utf-8") as out:
        out.write("{")
        for index, (key, value) in enumerate(ledger.items()):
            if index:
                out.write(",")
            out.write(json.dumps(key) + ":")
            if key == "outputs" and output_journal is not None:
                out.write("[")
                output_journal.copy_to(out, ledger["compact_receipt"]["output_count"])
                out.write("]")
                continue
            if not isinstance(value, list):
                out.write(json.dumps(value, separators=(",", ":")))
                continue
            out.write("[")
            for start in range(0, len(value), 4096):
                if start:
                    out.write(",")
                out.write(json.dumps(value[start:start+4096], separators=(",", ":"))[1:-1])
            out.write("]")
        out.write("}\n")


def replay_ledger(observer, destination, protocol, origin, run_id, epoch_ns, deadline):
    """Join frozen timestamps and spool in their original append order on the controller."""
    if destination.exists():
        raise ValueError("Autobahn ledger destination already exists")
    ledger = json.loads((observer/"ledger-inputs.json").read_bytes())
    count = ledger.pop("frozen_output_count")
    if type(count) is not int or count != ledger["compact_receipt"]["output_count"]:
        raise ValueError("Autobahn frozen output count disagrees with the compact receipt")
    ledger["origin_stages"] = origin_stages(ledger, protocol, origin, run_id)
    ledger["origin_stages"].update(primary_roles(
        observer/"role-snapshot.json", epoch_ns, deadline, ledger["observed_us"]))
    with (observer/"outputs.spool").open("r", encoding="utf-8") as stream:
        journal = OutputJournal(stream)
        journal.count = count
        write_ledger(destination, ledger, journal)


def collect(args, *, output_journal=None):
    now = lambda: max(0,(time.clock_gettime_ns(time.CLOCK_MONOTONIC)-args.epoch_ns)//1000)
    deadline = args.warmup_us+args.duration_us+args.drain_us
    count = (args.warmup_us+args.duration_us)*args.rate//1_000_000
    global_rate=getattr(args,'global_rate',None)
    origins=[int(v) for v in args.honest_origins.split(',')] if getattr(args,'honest_origins',None) else []
    if global_rate is not None:
        from compact_campaign import origin_plan, arrival_offset_us
        population=[int(v) for v in args.planned_counts.split(',')]
        plan=origin_plan(global_rate,args.warmup_us+args.duration_us,len(population),origins)
        if args.origin in origins:count=plan['counts'][args.origin]
    def scheduled(sequence):
        return arrival_offset_us(plan,args.origin,sequence) if global_rate is not None and args.origin in origins else sequence*1_000_000//args.rate
    # A per-origin schedule closes at the same half-open cutoff as the
    # global schedule. The drain is exclusively for earlier admissions.
    admission_end=args.warmup_us+args.duration_us
    detailed=getattr(args,"cohort_observer","full")=="full"
    if output_journal is not None and not detailed:
        raise ValueError("only full observers record Autobahn output rows")
    planned=getattr(args,"planned_counts",None)
    counts=[int(value) for value in planned.split(",")] if planned else [0]*args.origin+[count]
    if args.origin>=len(counts) or counts[args.origin]!=count:raise ValueError("Origin finite plan differs from arrival schedule")
    receipt=native_receipts.Receipt(counts,args.useful_bytes)
    admitted=bytearray((count+7)//8)
    native_enqueued=0
    requests={}
    for sequence in range(count if detailed else 0):
        payload=application_payload(args.origin,sequence,args.useful_bytes)
        _,_,_,identity=request_identity(payload)
        requests[identity]={"request_id":identity,"origin":args.origin,"sequence":sequence,
                            "useful_bytes":args.useful_bytes,"scheduled_us":scheduled(sequence),
                            "admitted_us":None,"batch_ready_us":None,"materialized_us":None}
    ledger={"requests":list(requests.values()),"output_index_base":0,"outputs":[],"batches":[],
            "window_start_us":args.warmup_us,"window_end_us":args.warmup_us+args.duration_us,
            "observed_us":deadline,"clock":"same-host CLOCK_MONOTONIC; origin ingress/materializer process",
            "cohort_observer":"full" if detailed else "compact"}
    trace = detailed and bool(getattr(args, "stage_run_id", None))
    admitted_count = completed_count = 0
    def ingress():
        nonlocal native_enqueued, admitted_count
        stream=None
        try:
            host,port=args.address.rsplit(":",1)
            while time.clock_gettime_ns(time.CLOCK_MONOTONIC)<args.epoch_ns+admission_end*1000:
                try: stream=socket.create_connection((host,int(port)),timeout=0.2);break
                except OSError: time.sleep(0.01)
            if stream is None:return
            stream.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            stream.settimeout(max(0.001,deadline/1e6))
            rows=list(requests.values()) if detailed else None
            for sequence in range(count):
                due=args.epoch_ns+scheduled(sequence)*1000
                while time.clock_gettime_ns(time.CLOCK_MONOTONIC)<due:
                    time.sleep(max(0,min(0.001,(due-time.clock_gettime_ns(time.CLOCK_MONOTONIC))/1e9)))
                payload=application_payload(args.origin,sequence,args.useful_bytes)
                stamp=now()
                if stamp>=admission_end:break
                admitted[sequence//8]|=1<<(sequence%8)
                admitted_count += 1
                if detailed:rows[sequence]["admitted_us"]=stamp
                # Admission is this independent application ingress; native send
                # backpressure delays subsequent arrivals but never their schedule.
                stream.sendall(struct.pack(">I",len(payload))+payload)
                native_enqueued+=1
                if detailed:rows[sequence]["native_enqueued_us"]=now()
        except (OSError,TimeoutError) as error:
            ledger["ingress_stop_reason"]=str(error)
        finally:
            if stream:stream.close()
    thread=threading.Thread(target=ingress,daemon=True);thread.start()
    header_path=args.observer_dir/"primary"/"slots.jsonl"
    headers=[]; pending=0; offset=0; buffer=b""; seen=set(); available={}
    worker_offsets={worker: [0,b""] for worker in range(args.workers)}
    backlog = deque()
    materializer = dict(batches={}, verified_transactions=0, validation_cpu_ns=0,
                        publish_cpu_ns=0, max_queued_batches=0)
    prefix_ready = prefix_pickup = prefix_verified = 0
    slot_buffer={};next_slot=1;previous_headers={}
    adaptive = detailed and global_rate is not None and args.drain_us == 5_000_000
    poll_at = admission_end
    ready = False
    while now()<deadline:
        if adaptive and now() >= poll_at:
            poll_at = now()+20_000
            if not ready and not thread.is_alive() and admitted_count == completed_count:
                (args.observer_dir / "drain.ready").touch(exist_ok=False)
                ready = True
            if ready and (args.observer_dir / "drain.release").is_file():
                ledger["observed_us"] = min(now(), deadline)
                break
        if header_path.exists():
            with header_path.open("rb") as stream:
                stream.seek(offset);chunk=stream.read();offset+=len(chunk);buffer+=chunk
            lines=buffer.split(b"\n");buffer=lines.pop()
            pickup = now() if trace and lines else None
            for line in lines:
                if not line:continue
                event=json.loads(line)
                if event["event"]=="header":
                    slot_buffer.setdefault(event["slot"],[]).append(event)
                elif event["event"]=="complete":
                    if event["slot"]!=next_slot:raise ValueError("native commit slot sequence has a gap")
                    # The paper requires a deterministic within-slot zipper.
                    # Upstream's unused application upcall iterates a HashMap;
                    # linearize the exact committed slot set here, not votes.
                    complete=slot_buffer.pop(next_slot,[])
                    for header in complete:
                        header.update(accepted_us=event.get("accepted_us"), committed_us=event.get("committed_us"))
                        if trace:
                            header.update(slot_ready_us=event.get("ordered_us"), slot_pickup_us=pickup)
                    headers.extend(canonical_slot(complete,previous_headers))
                    next_slot+=1
                else:raise ValueError("unknown native slot observation")
        # A local availability marker is emitted after a native Store read has
        # completed, and atomic rename makes only complete payloads visible.
        for worker in range(args.workers):
            directory=args.observer_dir/f"worker-{worker}"
            journal=directory/"available.jsonl"
            if not journal.exists():continue
            state=worker_offsets[worker]
            with journal.open("rb") as stream:
                stream.seek(state[0]); chunk=stream.read();state[0]+=len(chunk);state[1]+=chunk
            lines=state[1].split(b"\n");state[1]=lines.pop()
            pickup = now() if trace and lines else None
            for line in lines:
                if line:
                    backlog.append((directory, json.loads(line), pickup))
        # Interleave validation with prefix publication. A burst of unrelated
        # future lane tips must not starve already committed slots.
        validation_start = time.thread_time_ns() if trace and backlog else None
        if validation_start is not None:
            materializer["max_queued_batches"] = max(materializer["max_queued_batches"], len(backlog))
        validated = 0
        for _ in range(min(64, len(backlog))):
            directory, meta, pickup = backlog.popleft()
            digest = meta["digest"]
            if digest in available or digest in seen:
                continue
            raw = (directory/f"batch-{digest}.bin").read_bytes()
            # Validate the whole native object and every body once before use.
            # Only immutable identities survive until the header is committed.
            identities = [request_identity(payload) for payload in decode_batch(raw, digest)]
            for origin, sequence, useful, identity in identities:
                if origin == args.origin:
                    if sequence>=count or useful!=args.useful_bytes:raise ValueError("native payload absent from own finite manifest")
                    if not admitted[sequence//8]&(1<<(sequence%8)):raise ValueError("native payload observed before application admission")
                    if detailed:
                        row=requests[identity]
                        row["batch_ready_us"]=max(row["admitted_us"],meta["available_us"])
            payload_bytes = len(raw) - 12 - 8 * len(identities)
            if trace:
                materializer["verified_transactions"] += len(identities)
                meta.update(pickup_us=pickup, verified_us=now())
            available[digest] = meta, identities, payload_bytes
            validated += len(identities)
            if validated >= 4096:
                break  # Finish the current batch, then give publication a turn.
        if validation_start is not None:
            materializer["validation_cpu_ns"] += time.thread_time_ns() - validation_start
        if trace:
            started = time.thread_time_ns()
        while pending<len(headers):
            header=headers[pending]
            if any(digest not in available and digest not in seen for digest in header["batches"]):break
            if trace:
                # Account for the entire required prefix. A late earlier batch
                # can stall this header even if all its own bytes arrived early.
                slot = header["slot_ready_us"]
                prefix_pickup = max(prefix_pickup, header["slot_pickup_us"])
                for digest in header["batches"]:
                    if digest not in seen:
                        meta = available[digest][0]
                        prefix_ready = max(prefix_ready, meta["available_us"])
                        prefix_pickup = max(prefix_pickup, meta["pickup_us"])
                        prefix_verified = max(prefix_verified, meta["verified_us"])
                prefix_ready = max(prefix_ready, slot or 0)
                prefix_verified = max(prefix_verified, prefix_pickup)
            first_batch = len(receipt.batches)
            for digest in header["batches"]:
                if digest in seen:continue
                meta,identities,payload_bytes=available[digest]
                materialized=now()
                if materialized>deadline:
                    # Preserve on-time batches without advancing past this header.
                    if len(receipt.batches) > first_batch:
                        ledger["partial_header_batches"] = [
                            row["exact_batch_id"] for row in receipt.batches[first_batch:]]
                    break
                seen.add(digest)
                del available[digest]
                if trace:
                    materializer["batches"][digest] = [slot, prefix_ready, prefix_pickup, prefix_verified]
                if detailed:
                    batch = {"exact_batch_id":digest,"payload_bytes":payload_bytes,"materialized_us":materialized}
                    if meta.get("sealed_us") is not None:
                        batch["sealed_us"] = meta["sealed_us"]
                    ledger["batches"].append(batch)
                for origin,sequence,useful,identity in identities:
                    ordinal=receipt.output_count
                    receipt.output(origin,sequence,useful,identity,digest,args.warmup_us<=materialized<args.warmup_us+args.duration_us)
                    if detailed:
                        output={"request_id":identity,"origin":origin,"sequence":sequence,"useful_bytes":useful,
                                "output_index":ordinal,"exact_batch_id":digest,"materialized_us":materialized}
                        if output_journal is not None:
                            output_journal.append(output)
                        if output_journal is None or (trace and origin == args.origin):
                            ledger["outputs"].append(output)
                    if origin==args.origin and detailed:
                        row=requests.get(identity)
                        if row is None:raise ValueError("native output absent from own finite manifest")
                        if row["materialized_us"] is None:
                            completed_count += 1
                        row["materialized_us"]=materialized
                receipt.batch(digest,payload_bytes)
            else:
                pending+=1
                continue
            break
        if trace:
            materializer["publish_cpu_ns"] += time.thread_time_ns() - started
        if not backlog:
            time.sleep(0.001)
    if adaptive:
        (args.observer_dir / "drain.closed").touch()
    ledger["native_ordered_headers"]=headers
    ledger["contiguous_headers_materialized"]=pending
    ledger["payload_blocked_headers"]=len(headers)-pending
    ledger["compact_receipt"]=receipt.finish()
    ledger["admitted_bits"]=admitted.hex()
    ledger["native_enqueued_count"]=native_enqueued
    # Clip ingress work still blocked at the finite boundary, without inventing
    # rejects or counting later completions.
    for row in ledger["requests"]:
        for field in ("admitted_us","batch_ready_us","materialized_us"):
            if row.get(field) is not None and row[field]>deadline:row[field]=None
    if trace:
        # Distinguish a stalled prefix from an observer backlog even when the
        # stalled transactions have no post-commit latency samples. An unseen
        # marker means only that this observer has not picked it up by cutoff.
        front = set(headers[pending]["batches"]) if pending < len(headers) else set()
        front.difference_update(seen, available)
        queued = front.intersection(meta["digest"] for _, meta, _ in backlog)
        materializer.update(queued_markers=len(backlog), unpublished_batches=len(available),
                            pending_headers=len(headers)-pending, front_queued=len(queued),
                            front_unobserved=len(front)-len(queued))
        ledger["materializer"] = materializer
        if getattr(args, "defer_stages", False):
            # The observer must validate bytes and timestamp each output live.
            # Preserve the full append journal plus the origin's timing inputs.
            # Do not build a second copy of all peer outputs during the lease.
            output_journal.flush()
            ledger["frozen_output_count"] = output_journal.count
            snapshot = args.observer_dir / "primary" / "io.json"
            if snapshot.is_file():
                shutil.copyfile(snapshot, args.observer_dir / "role-snapshot.json")
            write_ledger(args.observer_dir / "ledger-inputs.json", ledger)
            return None
        ledger["origin_stages"] = origin_stages(ledger, args.stage_protocol, args.origin, args.stage_run_id)
        ledger["origin_stages"].update(primary_roles(
            args.observer_dir / "primary" / "io.json", args.epoch_ns, deadline, ledger["observed_us"]))
    write_ledger(args.output, ledger, output_journal)
    # In journal mode the on-disk ledger is authoritative. Never hand off
    # the origin-only timing join as if it were the full output stream.
    return ledger if output_journal is None else None


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("origin","rate","useful-bytes","epoch-ns","warmup-us","duration-us","drain-us","workers"):
        p.add_argument("--"+name,type=int,required=True)
    p.add_argument("--address",required=True);p.add_argument("--observer-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--cohort-observer",choices=("full","compact"),default="full")
    p.add_argument("--planned-counts",help="Common per-origin finite request counts, comma separated")
    p.add_argument('--global-rate',type=int)
    p.add_argument('--honest-origins')
    p.add_argument('--stage-protocol', choices=('autobahn', 'autobahn-blips'))
    p.add_argument('--stage-run-id')
    p.add_argument('--defer-stages', action='store_true')
    args=p.parse_args()
    if args.defer_stages:
        if args.cohort_observer != "full" or not args.stage_run_id or args.stage_protocol != "autobahn":
            raise ValueError("deferred capture requires a full Autobahn observer")
        args.observer_dir.mkdir(mode=0o700, exist_ok=True)
        with (args.observer_dir/"outputs.spool").open("x", encoding="utf-8") as stream:
            collect(args, output_journal=OutputJournal(stream))
    elif args.cohort_observer == "full":
        with tempfile.TemporaryFile("w+", encoding="utf-8", dir=args.output.parent) as stream:
            collect(args, output_journal=OutputJournal(stream))
    else:
        collect(args)

if __name__=="__main__":main()
