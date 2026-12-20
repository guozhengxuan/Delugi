#!/usr/bin/env python3
"""Owned WireGuard overlay for finite WAN experiments.

Run over authenticated SSH on dedicated test hosts. Keys stay on their host;
only exact peer /32 routes are installed. No NAT or default route changes.
Managed peers use their VPC address within a region and EIP across regions.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

PORT = 51820
MTU = 1380
PRIVATE_NETWORKS = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))


def identity(nonce):
    if not isinstance(nonce, str) or not re.fullmatch('[0-9a-f]{32}', nonce):
        raise ValueError('128-bit owned overlay identity required')
    return 'dgw' + nonce[:12], Path('/run/delugi-wan-' + nonce)


def settings(value=None, nodes=4):
    value = value or {}
    defaults = {'nodes':nodes,'subnet':'10.231.0.0/24','port':PORT,'mtu':MTU,'keepalive_s':15}
    if not isinstance(value,dict) or set(value)-set(defaults):
        raise ValueError('unknown overlay setting')
    result = dict(defaults,**value)
    if type(result['nodes']) is not int or result['nodes'] != nodes or not 4<=nodes<=50:
        raise ValueError('overlay must cover the exact committee')
    for key,low,high in [('port',1024,65535),('mtu',576,9000),('keepalive_s',1,300)]:
        if type(result[key]) is not int or not low<=result[key]<=high:
            raise ValueError('invalid overlay '+key)
    net=ipaddress.ip_network(result['subnet'],strict=True)
    if net.version!=4 or not any(net.subnet_of(x) for x in PRIVATE_NETWORKS) or net.num_addresses<nodes+2:
        raise ValueError('overlay requires an RFC1918 subnet with space for all members')
    return result


def address(replica, config=None):
    c=settings(config,(config or {}).get('nodes',4))
    if type(replica) is not int or not 0 <= replica < c['nodes']:
        raise ValueError('explicit replica identity outside the committee')
    return str(ipaddress.ip_network(c['subnet'])[replica+1])


def endpoint(ip, *, private, subnet):
    """Validate the chosen underlay, never route the tunnel through itself."""
    if not isinstance(ip, str):
        raise ValueError('literal IPv4 endpoint required')
    addr = ipaddress.IPv4Address(ip)
    if private:
        if not any(addr in block for block in PRIVATE_NETWORKS) or addr in ipaddress.ip_network(subnet):
            raise ValueError('VPC endpoint must be RFC1918 and outside the overlay')
    elif not addr.is_global or addr.is_multicast:
        raise ValueError('literal public unicast IPv4 peer required')
    return str(addr)


def peers_for(replica, peers, config=None):
    c=settings(config,(config or {}).get('nodes',4));address(replica,c)
    if (not isinstance(peers, list) or len(peers) != c['nodes']-1 or
            {p.get('replica') for p in peers} != set(range(c['nodes'])) - {replica}):
        raise ValueError('exactly the other replica identities required')
    result = []
    for p in peers:
        field = 'private_ipv4' if 'private_ipv4' in p else 'public_ipv4'
        if set(p) != {'replica', field, 'public_key'}:
            raise ValueError('one endpoint and public key required per peer')
        ip = endpoint(p[field], private=field == 'private_ipv4', subnet=c['subnet'])
        if len(base64.b64decode(p['public_key'], validate=True)) != 32:
            raise ValueError('invalid WireGuard public key')
        result.append({'replica': p['replica'], field: ip,
                       'public_key': p['public_key'], 'overlay_ipv4': address(p['replica'],c)})
    if (len({p.get('private_ipv4') or p.get('public_ipv4') for p in result}) != c['nodes']-1
            or len({p['public_key'] for p in result}) != c['nodes']-1):
        raise ValueError('distinct peer endpoints and keys required')
    return sorted(result, key=lambda p: p['replica'])


def timeout_from_rtt(rows):
    """Conservative common delay-bound input; native timer multipliers remain."""
    expected = {(i, j) for i in range(4) for j in range(4) if i != j}
    if len(rows) != 12 or {(r['source'], r['target']) for r in rows} != expected:
        raise ValueError('all twelve directed paths must be measured')
    maxima = []
    for row in rows:
        samples = row['rtt_ms']
        if len(samples) < 20 or any(type(x) not in (int, float) or not math.isfinite(x) or x <= 0 for x in samples):
            raise ValueError('twenty positive RTT observations per directed path required')
        if row.get('loss_percent') != 0:
            raise ValueError('resolve calibration packet loss before choosing the timeout')
        maxima.append(max(samples))
    # Simple-IT's pinned default is a 1000ms round timeout (500ms fast path).
    # Preserve that WAN-friendly floor, increasing it if measured paths need it.
    delta = max(1000, math.ceil(1.5 * max(maxima) / 100) * 100)
    if delta > 60000:
        raise ValueError('observed path exceeds the supported timeout envelope')
    return {'Delta_ms': delta, 'maximum_observed_rtt_ms': max(maxima),
            'rule': 'ceil(1.5 * maximum observed RTT / 100 ms) * 100 ms; minimum 1000 ms from pinned Simple-IT',
            'added_delay_ms': 0, 'native_timer_multipliers_preserved': True}


def command(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30, **kwargs).stdout.strip()


def guest(request):
    if os.geteuid() != 0:
        raise ValueError('dedicated-host root required')
    action, nonce = request['action'], request['nonce']
    iface, root = identity(nonce)
    c=settings(request.get('settings'),request.get('settings',{}).get('nodes',4))
    expected = {'nonce': nonce, 'replica': request['replica']}
    if 'settings' in request:expected['settings']=c
    address(request['replica'],c)
    if root.exists():
        if root.is_symlink() or root.stat().st_uid != os.geteuid() or json.loads((root/'owner.json').read_text()) != expected:
            raise ValueError('overlay directory ownership differs')
    elif action == 'key':
        root.mkdir(mode=0o700)
        (root/'owner.json').write_text(json.dumps(expected))
    elif action == 'clear':
        # Missing state is not permission to delete an existing interface.
        if any(x['ifname'] == iface for x in json.loads(command(['ip', '-j', 'link', 'show']))):
            raise ValueError('interface exists without ownership evidence')
        return {'status': 'absent'}
    else:
        raise ValueError('prepare this owned overlay first')
    if action == 'key':
        key = root/'private.key'
        if key.is_symlink():
            raise ValueError('symlinked private key')
        if not key.exists():
            with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as out:
                out.write(command(['wg', 'genkey']) + '\n')
        return {'public_key': command(['wg', 'pubkey'], input=key.read_text()),
                'replica': request['replica'], 'interface': iface}
    links = [x for x in json.loads(command(['ip', '-j', 'link', 'show'])) if x['ifname'] == iface]
    if links and links[0].get('ifalias') != 'delugi-wan:' + nonce:
        raise ValueError('interface belongs to another owner')
    if action == 'clear':
        if links:
            command(['ip', 'link', 'delete', 'dev', iface])
        shutil.rmtree(root)
        return {'status': 'removed', 'interface': iface}
    if action != 'configure':
        raise ValueError('unsupported overlay action')
    peers = peers_for(request['replica'], request['peers'],c)
    selected = {'peers': peers, 'MTU': c['mtu'], 'port': c['port'], 'keepalive_s':c['keepalive_s']}
    marker = root/'configuration.json'
    if marker.exists() and json.loads(marker.read_text()) != selected:
        raise ValueError('overlay peers changed after preparation')
    marker.write_text(json.dumps(selected))
    if not links:
        command(['ip', 'link', 'add', iface, 'type', 'wireguard'])
        command(['ip', 'link', 'set', 'dev', iface, 'alias', 'delugi-wan:' + nonce])
    # wg reads the key from a file; no private key appears in process arguments.
    command(['wg', 'set', iface, 'listen-port', str(c['port']), 'private-key', str(root/'private.key')])
    for p in peers:
        ip = p.get('private_ipv4') or p['public_ipv4']
        command(['wg', 'set', iface, 'peer', p['public_key'], 'allowed-ips', p['overlay_ipv4']+'/32',
                 'endpoint', ip+':'+str(c['port']), 'persistent-keepalive', str(c['keepalive_s'])])
    command(['ip', 'address', 'replace', address(request['replica'],c)+'/32', 'dev', iface])
    command(['ip', 'link', 'set', 'dev', iface, 'mtu', str(c['mtu']), 'up'])
    for p in peers:
        command(['ip', 'route', 'replace', p['overlay_ipv4']+'/32', 'dev', iface])
    return {'status': 'configured', 'interface': iface, 'address': address(request['replica'],c), **selected}


if __name__ == '__main__':
    try:
        print(json.dumps(guest(json.load(sys.stdin))))
    except Exception as error:
        # Subprocess exceptions can include commands; keys never leave the host.
        print(json.dumps({'status': 'failed', 'error_type': type(error).__name__,
                          'message': str(error) if isinstance(error, ValueError) else 'owned overlay operation failed'}))
        raise SystemExit(1)
