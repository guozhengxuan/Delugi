"""Build a local sensitivity model from a Simple-IT TCP echo ring.

The input has no addresses or host credentials. No attempt is made to
recover actual under-load one-way delays from an idle RTT measurement.
"""

import hashlib
import json
import math
from pathlib import Path
from statistics import median

import timing_calibration


def replay_model(path, nodes):
    """Validate every raw echo and distinguish sampled and estimated pairs."""
    with Path(path).open('rb') as stream:
        raw = stream.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ValueError('echo ring exceeds 1 MiB')
    data = json.loads(raw)
    if (not isinstance(data, dict) or set(data) != {'regions', 'observed_rtt'}):
        raise ValueError('expected regions and observed_rtt')
    placement = data['regions']
    if (not isinstance(placement, list) or len(placement) != nodes or
            any(not isinstance(r, str) or not 1 <= len(r) <= 80 for r in placement)):
        raise ValueError('expected one region per replica in replica order')
    regions = list(dict.fromkeys(placement))
    rows = data['observed_rtt']
    if (not isinstance(rows, list) or len(rows) != 3 * nodes or
            any(not isinstance(r, dict) for r in rows)):
        raise ValueError('expected three complete Simple-IT role rings')
    samples = {}
    for role in range(3):
        selected = [r for r in rows if r.get('protocol_role_index') == role]
        edges = {(i, (i + 1) % nodes, role) for i in range(nodes)}
        for (i, j, _), obs in timing_calibration.edge_records(
                selected, edges, require_roles=True).items():
            pair = tuple(sorted((placement[i], placement[j])))
            samples.setdefault(pair, []).append(obs['median'] / 2)

    def pair(a, b):
        return tuple(sorted((a, b)))

    direct = {k: median(v) for k, v in samples.items()}
    # Only fill missing pairs. Never shorten a directly sampled regional edge.
    paths = {(a, b): 0. if a == b else direct.get(pair(a, b), math.inf)
             for a in regions for b in regions}
    for k in regions:
        for a in regions:
            for b in regions:
                paths[a, b] = min(paths[a, b], paths[a, k] + paths[k, b])
    profiles = []
    for i, a in enumerate(regions):
        for b in regions[i:]:
            if a == b and placement.count(a) == 1:
                continue
            key = pair(a, b)
            if a == b and key not in direct:
                raise ValueError('no sampled intra-region link for ' + a)
            delay = direct.get(key, paths[a, b])
            if not 0 <= delay <= 1000:
                raise ValueError('model exceeds local replay delay bounds')
            profiles.append(dict(regions=[a, b], one_way_ms=delay,
                                 echo_series=len(samples.get(key, [])),
                                 basis='median_rtt_halved' if key in direct else 'shortest_sampled_path'))
    matrix = [[0. if i == j else direct.get(pair(a, b), paths[a, b])
               for j, b in enumerate(placement)] for i, a in enumerate(placement)]
    return dict(kind='simpleit-local-ring-v1', measured_wan=False,
                source_sha256=hashlib.sha256(raw).hexdigest(),
                regions=placement, regional_pairs=profiles, matrix_ms=matrix,
                echo_samples=sum(len(r['samples_ms']) for r in rows),
                sampled_directed_edges=nodes,
                egress_scope='all remote streams per sender, including intra-region')
