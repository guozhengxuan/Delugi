"""Reduce a frozen Delugi trace against only this replica's own request credits."""
import json
from pathlib import Path
import sys

from cohort_metrics import identity
from cohort_store import MAX_PAGE_ENTRIES
import latency_decomposition as detail
from stage_summary import OriginStages
from role_summary import delugi_spans


def reduce_origin(replica, instance, start, end, trace, requests, outputs):
    if (trace.get('schema') not in (detail.dt.CURRENT, detail.dt.LEGACY)
            or trace.get('replica') != replica or trace.get('dropped') != 0
            or trace.get('run_error') is not None or not start < end):
        raise ValueError('incomplete or mismatched Delugi trace')
    context = detail.first(trace['events'], 'run_context')
    if context is None or context['detail']['instance'] != instance:
        raise ValueError('Delugi trace and cohort belong to different runs')
    stages = OriginStages('delugi', replica, identity(instance))
    rounds, sealed, materialized = {}, {}, {}
    for event in sorted(trace['events'], key=lambda e: e['at_us']):
        rounds.setdefault(event['round'], []).append(event)
        if event['event'] in ('batch_materialized', 'batch_sealed'):
            table = sealed if event['event'] == 'batch_sealed' else materialized
            table.setdefault(identity(event['detail']['exact_batch_id']), event)
    own = {}
    for row in outputs:
        if row['origin'] == replica:
            own.setdefault(identity(row['id']), row)
    seen = set()
    for request in requests:
        key = identity(request['id'])
        if request['origin'] != replica or key in seen:
            raise ValueError('wrong or repeated Delugi request')
        seen.add(key)
        if not start <= request['scheduled_us'] < end:
            continue
        admitted, done = request.get('admitted_us'), request.get('materialized_us')
        if done is None:
            stages.add(admitted, None, [])
            continue
        output = own.get(key)
        if output is None or output['materialized_us'] != done or request.get('rejected_us') is not None:
            raise ValueError('credited completion differs from Delugi output')
        batch = identity(output['exact_batch_id'])
        if batch not in sealed or batch not in materialized:
            stages.add(admitted, done, [], reason='missing_exact_batch_boundary')
            continue
        try:
            intervals = detail.request_stages(request, output, sealed[batch], materialized[batch], rounds)
        except ValueError as exc:
            stages.add(admitted, done, [], reason=str(exc))
        else:
            stages.add_intervals(admitted, done, intervals)
    return dict(stages.report(), **delugi_spans(trace, start))


def guest(controller, replica, instance, start, end):
    # Do not retain a second copy of the entire control transcript on the guest.
    trace = detail.read_trace(controller, replica)
    controller.commands.clear()

    def rows(kind):
        offset, total = 0, None
        while True:
            page = controller.request(replica, kind, offset=offset, limit=MAX_PAGE_ENTRIES)['reply']['data']
            controller.commands.clear()
            entries = page['entries']
            if (page['replica'] != replica or (total is not None and total != page['total'])
                    or page['manifest']['body']['instance'] != instance):
                raise ValueError('inconsistent frozen Delugi stream')
            total = page['total']
            offset += len(entries)
            if (len(entries) > MAX_PAGE_ENTRIES or offset > total or (not entries and offset < total)
                    or page['next_offset'] != (offset if offset < total else None)):
                raise ValueError('invalid Delugi page sequence')
            yield from entries
            if offset == total:
                return

    report = reduce_origin(replica, instance, start, end, trace, rows('cohort'), rows('outputs'))
    return dict(report, loopback_control=controller.traffic[replica])


if __name__ == '__main__':
    from run_network import Controller
    path = Path(sys.argv[1])
    config = json.loads(path.read_text())
    replica, start, end = map(int, sys.argv[2:])
    addresses = config['control_addresses']
    if addresses[replica].rsplit(':', 1)[0] != '127.0.0.1':
        raise ValueError('stage collector requires a replica-local control socket')
    controller = Controller(config, path.parent, range(len(addresses)))
    print(json.dumps(guest(controller, replica, config['instance'], start, end)))
