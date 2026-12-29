"""One saved deployment, one parameter file: fab plan / create / remote / logs."""
from fabric import task
from bench.config import select_parameters, selected_nodes
from bench.remote import Bench, manage
import json


SWEEP = {
    'protocols': 'Comma-separated protocol IDs, e.g. delugi,raptr,simpleit-mempool.',
    'nodes': 'Committee size or comma-separated sizes, e.g. 7,10,50.',
    'rate': 'Increasing comma-separated aggregate tx/s, e.g. 500,2000,8000.',
    'tx_size': 'Useful bytes per transaction (1 to 4096).',
    'refine_points': 'Maximum extra rates per committee, or per protocol in protocol mode (0 disables).',
    'refine_scope': 'shared or protocol. Protocol mode allows up to two extra rates per curve.',
}
FLEETS = {'nodes': 'Target only these committee sizes, e.g. 7,10. Omit for all saved sizes.'}


def show(value):
    print(json.dumps(value,indent=2,sort_keys=True))


def _select(params, protocols, nodes, rate, tx_size, refine_points, refine_scope, duration, warmup):
    from bench.config import _number
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    if warmup is not None:
        selected['bench']['warmup'] = _number(warmup, 'warmup')
    if duration is not None:
        selected['bench']['duration'] = _number(duration, 'duration')
    return selected


@task(help={**SWEEP, 'workload_only': 'Resolve workloads without reading deployment settings or leases.'})
def plan(ctx, settings='settings.json', params='parameters.json', output=None, protocols=None,
         nodes=None, rate=None, tx_size=None, refine_points=None, workload_only=False, refine_scope=None, duration=None, warmup=None):
    """Validate and resolve all parameters offline; no SDK/SSH/provisioning."""
    selected = _select(params, protocols, nodes, rate, tx_size, refine_points, refine_scope, duration, warmup)
    if workload_only:
        from bench.config import campaign, adapters, parameters
        planned = campaign.create_plan(parameters(selected))
        result = dict(plan=planned, resolved=adapters.resolve_plan(planned),
                      no_cloud_calls=True, no_ssh=True, workload_only=True)
    else:
        result = Bench(settings, selected).describe()
    from evidence_progress import limits
    from campaign_execute import validate_resolved
    validate_resolved(result['resolved'])
    cfg = result['plan']['config']
    seconds = cfg['duration']['warmup_s'] + cfg['duration']['measure_s']
    result['evidence_limits_by_rate'] = {str(r):limits(r * seconds) for r in cfg['total_honest_input_tps']}
    if output:
        from pathlib import Path
        path=Path(output)
        with path.open('x') as stream:json.dump(result,stream,indent=2)
    config = result['plan']['config']
    show({'trials':result['plan']['trial_count'],'plan_sha256':result['plan']['plan_sha256'],
        'maximum_trials':result['plan'].get('maximum_trial_count',result['plan']['trial_count']),
        'workload_only':workload_only, 'protocols':config['protocols'], 'nodes':config['committees'],
        'rate':config['total_honest_input_tps'], 'tx_size':config['useful_transaction_bytes'],
        'refinement':config.get('refinement'),
        'no_cloud_calls':True,'resolved':result['resolved'] if not output else str(path)})


@task(help=SWEEP.copy())
def create(ctx, settings='settings.json', params='parameters.json', protocols=None,
           nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Create or reuse the saved, budgeted testbed and authenticated host inventory."""
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    bench = Bench(settings, selected)
    show(bench.lifecycle('create'))


@task(help=SWEEP.copy())
def install(ctx, settings='settings.json', params='parameters.json', protocols=None,
            nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Verify and publish selected pinned artifacts once to the saved testbed."""
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    bench = Bench(settings, selected)
    show(bench.install())


@task(help=SWEEP.copy())
def local(ctx, manifest, output, params='parameters.json', unshaped_loopback=False,
          protocols=None, nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Execute local sweep diagnostics from verified binaries, with no cloud calls."""
    from run_sweep import local as execute, plan_for
    if not unshaped_loopback:
        raise ValueError('local diagnostics require explicit --unshaped-loopback')
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    result=execute(plan_for(selected),manifest,output)
    show(result)
    if result['status'] in ('failed','interrupted'):
        raise RuntimeError('local sweep failed, see retained evidence')


@task(help={**SWEEP, 'log_sample_hosts': 'Keep optional process logs from K hosts per healthy trial. Default all. Zero keeps only required evidence and control logs.'})
def remote(ctx, settings='settings.json', params='parameters.json', name=None, protocols=None,
           nodes=None, rate=None, tx_size=None, refine_points=None, log_sample_hosts=None, refine_scope=None):
    """Create/reuse, publish, run, verify and collect the entire selected matrix."""
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    bench = Bench(settings, selected)
    result=bench.remote(name, log_sample_hosts=log_sample_hosts);show(result)
    if result['status'] in ('failed','interrupted','completed_with_failures'):
        raise RuntimeError('benchmark contains failures, see retained run directory')


@task(help=SWEEP.copy())
def monitored(ctx, authorization, settings='settings.json', params='parameters.json', check_only=False,
              protocols=None, nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None, duration=None, warmup=None):
    """Run a single monitored lease, or validate its budget offline with --check-only."""
    from bench.config import read
    from bench.monitored import supervise, validate
    if any(value is not None for value in (protocols, nodes, rate, tx_size, refine_points, refine_scope, duration, warmup)):
        params = _select(params, protocols, nodes, rate, tx_size, refine_points, refine_scope, duration, warmup)
    bench = Bench(settings, params)
    approval = read(authorization)
    if check_only:
        plans = validate(bench, approval)
        import offline_campaign
        offline_campaign.validate_schedule(bench.plan)
        if bench.settings.root.exists():
            raise FileExistsError(bench.settings.root)
        show(dict(no_cloud_calls=True, budget_only=True, bandwidth_probe=False,
                  verification='after_release', plan_sha256=bench.plan['plan_sha256'],
                  nodes=sum(p['maximum_instances'] for p in plans), budget_fen=approval['budget_fen'],
                  prior_setup_fen=approval.get('prior_setup_fen', 0),
                  policy=approval['monitored_budget'], regions=[p['region'] for p in plans]))
        return
    result = supervise(settings, params, approval)
    show(result)
    if result.get('status') in ('failed', 'interrupted', 'completed_with_failures'):
        raise RuntimeError('monitored campaign contains failures, see retained run directory')


@task(help=SWEEP.copy())
def logs(ctx, settings='settings.json', params='parameters.json', name=None, protocols=None,
         nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Parse hash-checked downloaded logs into CSV/JSON/text (Narwhal style)."""
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    show(Bench(settings,selected).logs(name))


@task(help=SWEEP.copy())
def download(ctx, settings='settings.json', params='parameters.json', name=None, output=None,
             protocols=None, nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Bundle downloaded raw logs and results; never re-execute a trial."""
    from bench.logs import LogParser
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    show(LogParser(Bench(settings,selected).run_directory(name)).download(output))


@task(help=SWEEP.copy())
def plot(ctx, settings='settings.json', params='parameters.json', name=None, endpoint='admission', scale='auto',
         protocols=None, nodes=None, rate=None, tx_size=None, refine_points=None, refine_scope=None):
    """Plot every selected healthy/fault case, including censoring and failures."""
    from bench.plot import render
    selected = select_parameters(params, protocols, nodes, rate, tx_size, refine_points, refine_scope)
    from bench.logs import LogParser
    directory = Bench(settings,selected).run_directory(name)
    parser = LogParser(directory)
    result = render(parser.export()['summary'], directory/'figures', endpoint=endpoint, scale=scale)
    if parser.stages:
        from bench.decomposition import render as stages
        result['decomposition'] = stages(parser, directory/'figures')
    show(result)


@task
def decompose(ctx, cohorts=None, traces=None, output='latency-decomposition', protocol='delugi', config=None, replicas=None, verification=None, campaign=None):
    """Plot a saved five-protocol campaign, or replay raw Delugi or Raptr logs offline."""
    from pathlib import Path
    if campaign:
        if any((cohorts, traces, config, replicas, verification)):
            raise ValueError('choose a campaign or single-trial evidence')
        from bench.decomposition import render
        from bench.logs import LogParser
        show(render(LogParser(campaign), Path(output)))
        return
    if protocol=='delugi':
        if not cohorts or not traces:raise ValueError('Delugi requires --cohorts and --traces')
        from latency_decomposition import analyze, render
        report=analyze(cohorts,traces)
    elif protocol=='raptr':
        if not config or not replicas or not verification:raise ValueError('Raptr requires --config, --replicas and --verification')
        from raptr_latency_decomposition import analyze, render
        from run_raptr_shared_local import bounded_json
        verified=bounded_json(Path(verification),limit=64*1024**2)
        if verified.get('status') not in ('completed','passed'):raise ValueError('completed verified run required')
        report=analyze(config,replicas,verified['correct_replicas'],
            authentication=verified.get('authentication',verified.get('offline_verification',{})))
    else:raise ValueError('choose delugi or raptr')
    root=Path(output);root.mkdir(parents=True,exist_ok=True)
    (root/'decomposition.json').write_text(json.dumps(report,indent=2)+'\n')
    extra = {}
    if report.get('role_timing'):
        from bench import role_plot
        rows = [dict(protocol=protocol, role_timing=report['role_timing'])]
        extra['role_files'] = [role_plot.table(rows, root/'role-timing.csv'),
                               *role_plot.draw(rows, 'Single trial   /   local replay', root/'role-timing')]
    show({'report':str(root/'decomposition.json'),
          'figure':render({protocol.title():report},root/'decomposition.png'),
          'covered':report['covered'],'scheduled':report['scheduled'],'no_cloud_calls':True, **extra})


@task
def build_native(ctx, online=False, release=False, jobs=2, work_dir=None, prepare_only=False):
    """Build every native protocol locally into a shared external Cargo target."""
    import subprocess
    import sys
    from bench.config import ROOT
    command = [sys.executable, '-B', str(ROOT / 'scripts/build_unified_native.py'), '--jobs', str(jobs)]
    if work_dir:
        command.extend(['--work-dir', work_dir])
    for enabled, flag in ((online, '--online'), (release, '--release'), (prepare_only, '--prepare-only')):
        if enabled:
            command.append(flag)
    subprocess.run(command, check=True)


@task(help={'builder_inventory': 'Trusted single-host inventory for an independent Linux builder.',
            'nodes': 'Explicitly acquire a whole saved testbed and build on its first host.',
            'install_packages': 'Install build prerequisites on the dedicated builder.'})
def build(ctx, settings='settings.json', nodes=None, revision=None, builder_inventory=None,
          install_packages=False):
    """Build on one dedicated Linux host or explicitly select a saved fleet."""
    from bench.build import execute
    show(execute(settings,'dispatch',nodes,revision,builder_inventory=builder_inventory,
                 install_packages=install_packages))


@task
def build_status(ctx, settings='settings.json'):
    """Read the saved Linux build status without starting another build."""
    from bench.build import execute
    show(execute(settings,'status'))


@task
def build_collect(ctx, settings='settings.json', verifier_receipt=None):
    """Download the unified Linux release and bind its local verifier receipt."""
    from bench.build import execute
    show(execute(settings,'collect',verifier_receipt=verifier_receipt))


@task
def access(ctx, cidr, settings='settings.json', nodes=4):
    """Replace only the owned testbed's controller SSH /32 after an IP change."""
    from bench.access import update
    show(update(settings,cidr,nodes))


@task(help=FLEETS.copy())
def info(ctx, settings='settings.json', params='parameters.json', nodes=None):
    """Show saved exact instance ownership and lease expiry."""
    show(manage(settings,'info',selected_nodes(nodes)))


@task(help=FLEETS.copy())
def start(ctx, settings='settings.json', params='parameters.json', nodes=None):
    """Start only the exact instances belonging to this saved testbed."""
    show(manage(settings,'start',selected_nodes(nodes)))


@task(help=FLEETS.copy())
def stop(ctx, settings='settings.json', params='parameters.json', nodes=None):
    """Stop only the saved instances; disks/leases remain billable."""
    show(manage(settings,'stop',selected_nodes(nodes)))


@task(help=FLEETS.copy())
def destroy(ctx, settings='settings.json', params='parameters.json', nodes=None):
    """Release owned resources for --nodes or all saved sizes if omitted."""
    show(manage(settings,'destroy',selected_nodes(nodes)))


@task
def init(ctx, loom='../../Loom/benchmark/settings.json', lease_plans='', inventory=None, directory='.', state_directory=None):
    """Import Loom settings offline. Use --state-directory to choose a fresh deployment state path."""
    from bench.config import initialize
    show(initialize(directory,loom,[p.strip() for p in lease_plans.split(',') if p.strip()],inventory,state_directory))
