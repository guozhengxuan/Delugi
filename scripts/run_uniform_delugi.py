"""Run the regular sustained controller with source-specific local peer routes."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch

import run_sustained
import run_tcp_delay
import uniform_replay


class RoutedChildren(run_tcp_delay.ProxiedChildren):
    def child(self, binary, config_path, node_id, directory):
        if self.proxy is None:
            config = json.loads(config_path.read_bytes())
            self.proxy = uniform_replay.start(config['addresses'], self.delay_ms, self.egress_mbps)
        return super().child(binary, config_path, node_id, directory)


def main():
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    uniform_replay.add_arguments(parser)
    opts, runner_args = parser.parse_known_args()
    if not uniform_replay.enabled(opts.uniform_delay_ms, opts.uniform_egress_mbps):
        parser.error("uniform link settings required")
    target = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    target.add_argument('--output', type=Path, required=True)
    target.add_argument('--nodes', type=int, required=True)
    target.add_argument('--silent-first-leader', action='store_true')
    args, _ = target.parse_known_args(runner_args)
    if args.nodes != 4 or any(a.split('=')[0] == '--inventory' for a in runner_args):
        parser.error('uniform replay requires four local validators')
    factory = RoutedChildren(opts.uniform_delay_ms, uniform_replay.matrix(args.nodes, opts.uniform_delay_ms),
                             opts.uniform_egress_mbps)
    try:
        with patch.object(sys, 'argv', [sys.argv[0], *runner_args]), patch.object(run_sustained, 'Child', factory.child):
            status = run_sustained.main()
    finally:
        factory.close()
        if factory.proxy is not None:
            report = factory.proxy.report()
            (args.output/'proxy.json').write_text(json.dumps(report, allow_nan=False) + '\n')
    if status == 0:
        uniform_replay.validate(report, range(int(args.silent_first_leader), args.nodes))
    return status


if __name__ == '__main__':
    sys.exit(main())
