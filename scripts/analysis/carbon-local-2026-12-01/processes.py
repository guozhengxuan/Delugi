"""Reconstruct and run one December 1 loopback process cell using the pinned runners."""
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import sys

RESULTS = Path(__file__).resolve().parent
PIN = '74ce311fccba514b68bac2c864968449c05b9550'
PROTOCOLS = ('delugi', 'raptr', 'simpleit-mempool', 'simpleit-dispersed', 'autobahn', 'mysticeti-c')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('protocol', choices=PROTOCOLS)
    parser.add_argument('case', choices=('healthy', 'silent-first-leader', 'missing-data', 'finite-process-pause'))
    parser.add_argument('--checkout', required=True, type=Path, help='Local checkout of the measured source revision')
    parser.add_argument('--output', required=True, type=Path, help='A fresh trial directory')
    parser.add_argument('--binary', type=Path, help='Shared Delugi/Raptr executable')
    parser.add_argument('--receipt', type=Path, help='Build receipt for the shared executable or selected Simple-IT variant')
    parser.add_argument('--paper-root', type=Path, help='Preserved specification source matching the pinned manifest')
    parser.add_argument('--print', action='store_true', help='Print the native runner command without starting processes')
    args = parser.parse_args()
    source = args.checkout.resolve()
    revision = subprocess.check_output(['git', '-C', source, 'rev-parse', 'HEAD'], text=True).strip()
    if revision != PIN:
        parser.error(f'this replay uses revision {PIN}, received {revision}')
    sys.path[:0] = [str(source/'scripts'), str(source/'benchmark')]
    from bench.config import parameters
    from campaign_adapters import local_command, resolve

    config = parameters(json.loads((RESULTS.parent/'delta-wan-2026-11-18/parameters.json').read_text()))
    config.update(protocols=list(PROTOCOLS), fault_cases=['missing-data', 'silent-first-leader'])
    for protocol in PROTOCOLS:
        config['protocol_options'].setdefault(protocol, {})
    native_pause = args.case == 'finite-process-pause'
    if native_pause and args.protocol not in ('autobahn', 'mysticeti-c'):
        parser.error('the finite five-second pause cells use the native Autobahn and Mysticeti-C runners')
    if args.case == 'silent-first-leader' and args.protocol in ('autobahn', 'mysticeti-c'):
        parser.error('these local adapters expose finite timed process pauses without a first-leader startup gate')
    resolved = resolve(config, args.protocol, 4, 100, 'healthy' if native_pause else args.case)
    artifacts = {}
    if args.protocol in ('delugi', 'raptr'):
        if args.binary is None or args.receipt is None:
            parser.error('the shared executable requires --binary and its --receipt')
        artifacts = {'binary': str(args.binary.resolve()), 'build_receipt': str(args.receipt.resolve())}
    elif args.protocol.startswith('simpleit'):
        if args.receipt is None:
            parser.error('the Simple-IT executable requires its variant-specific --receipt')
        artifacts = {'build_receipt': str(args.receipt.resolve())}
    argv = local_command(resolved, artifacts, args.output, seconds=30, drain=15)
    if args.paper_root is not None:
        if args.protocol != 'delugi':
            parser.error('--paper-root applies to Delugi')
        argv[argv.index('--paper-repository')+1] = str(args.paper_root.resolve())
    if native_pause:
        argv.extend(['--faulty-replica', '1', '--pause-replica', '1', '--pause-after', '5', '--pause-seconds', '5'])
    if args.print:
        print(shlex.join(argv))
        return 0
    return subprocess.run(argv, cwd=source).returncode


if __name__ == '__main__':
    raise SystemExit(main())
