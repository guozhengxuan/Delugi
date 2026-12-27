"""Saved asynchronous Linux release on one existing builder or an explicit fleet."""
from pathlib import Path
import subprocess
import tempfile

from .config import Settings, read, ROOT
from .instance import InstanceManager
import alibaba_deployment as cloud
import aliyun_bench
import common_cloud_controller as controller


def _collected(plan, root):
    output = root/'collected'
    if not (output/'collection.json').is_file():
        return None
    record = read(output/'collection.json')
    state = read(output/'files'/'status.json')
    if (record.get('plan_sha256', plan['plan_sha256']) != plan['plan_sha256']
            or record['status'] != state['status'] or state['status'] not in ('completed','failed')
            or state.get('cleanup_confirmed') is not True
            or any(state.get(k) != plan.get(k) for k in ('nonce','revision','worker_sha256','runtime_sha256',
                                                          'install_packages','dedicated_builder'))):
        raise ValueError('saved build collection differs from selected plan')
    return state


def _dispatch_key(plan):
    return aliyun_bench.hash_json({k:v for k,v in plan.items() if k not in ('nonce','plan_sha256')})


def _prepare(selected, nodes, revision, builder_inventory, install_packages):
    if (nodes is None) == (builder_inventory is None):
        raise ValueError('choose one existing --builder-inventory or explicitly acquire a testbed with --nodes')
    if nodes is not None and str(nodes) not in selected.data['testbeds']:
        raise ValueError('no configured build testbed for this size')
    if type(install_packages) is not bool:
        raise ValueError('expected a boolean package installation option')
    revision = revision or subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip()
    controller.worker.revision(revision)
    if subprocess.check_output(['git','status','--porcelain','--untracked-files=normal'], cwd=ROOT, text=True).strip():
        raise ValueError('commit and push the build sources before dispatch')
    if builder_inventory is not None:
        # This host is never registered as a validator or managed by create/destroy.
        plan = controller.make_plan(read(builder_inventory), revision, install_packages=install_packages, dedicated=True)
        # Same input means the same nonce on dispatch retries. Changing SSH pins,
        # package installation, helpers or revision must create a different plan.
        family = selected.root/'dedicated-builds'/_dispatch_key(plan)
        latest = family/'latest.json'
        if latest.is_file():
            prior = controller.validate(read(latest), dispatch=True)
            if _dispatch_key(prior) != _dispatch_key(plan):
                raise ValueError('saved dedicated builder does not match this request')
            # An uncertain dispatch always reuses its nonce. Retry with a new
            # nonce only after collection proves the old failed build stopped.
            state = _collected(prior,family/prior['nonce'])
            if state is None or state['status'] != 'failed':
                plan = prior
        root = family/plan['nonce']
    else:
        manager = InstanceManager(selected, int(nodes))
        inventory = manager.create()
        plan = controller.make_plan(inventory, revision, install_packages=True)
        root = manager.root/'builds'/revision
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = root/'plan.json'
    if not path.exists():
        cloud.save(path, plan)
    else:
        saved = read(path)
        if _dispatch_key(saved) != _dispatch_key(plan) or (builder_inventory is not None and saved != plan):
            raise ValueError('build plan differs from selected host or compiler inputs')
        plan = saved
    controller.validate(plan, dispatch=True)
    if builder_inventory is not None:
        cloud.save(latest,plan)
    cloud.save(selected.root/'common-build.json', {'plan':str(path),'root':str(root)})
    return plan, root


def _bind(selected, output, verifier_receipt):
    from sweep_artifacts import bind
    path = Path(selected.data['artifacts'])
    catalog = read(path) if path.exists() else {}
    source = output/'files'/'publication'
    if not (source/'index.json').is_file() and (source/'publication.json').is_file():
        # Historical non-unified publications use the legacy catalog entry.
        if 'native' in read(output/'files'/'status.json').get('publication',{}):
            raise ValueError('missing unified publication index')
        catalog['common']['publication'] = str(output/'publication.json')
        cloud.save(path,catalog)
        return str(path)
    receipt = verifier_receipt or catalog.get('common',{}).get('local_verifier',{}).get('build_receipt')
    if not receipt:
        raise ValueError('release collected, bind --verifier-receipt to the local unified-build.json')
    # Verify the archived Linux receipt, every role and the current controller
    # sources before atomically replacing the catalog. This also applies on reuse.
    bound = Path(tempfile.mkdtemp(prefix='catalog-', dir=output))/'artifacts.json'
    bind(source, receipt, bound)
    catalog.update(read(bound))
    cloud.save(path, catalog)
    return str(path)


def execute(settings, action, nodes=None, revision=None, *, verifier_receipt=None,
            builder_inventory=None, install_packages=False):
    if action not in ('dispatch','status','collect'):
        raise ValueError('unknown build action')
    selected = Settings(settings)
    if selected.data.get('provider') == 'gcp':
        if nodes is not None:
            raise ValueError('GCP builds require a separate dedicated builder inventory')
        # A separate builder never consumes the single-use validator directory.
        selected.root = selected.root.with_name(selected.root.name + '-builder')
    selected.root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with cloud.lease_lock(selected.root/'dispatch'):
        if action == 'dispatch':
            plan, root = _prepare(selected, nodes, revision, builder_inventory, install_packages)
        else:
            saved = read(selected.root/'common-build.json')
            root = Path(saved['root'])
            plan = read(saved['plan'])
        output = root/'collected'
        state = _collected(plan,root)
        if state is not None:
            # A completed download can be bound after the host is retired.
            if action == 'dispatch':
                return {'plan':str(root/'plan.json'), 'collected':str(output), 'status':state['status']}
            if action == 'status':
                return {'status':state, 'collected':str(output)}
            result = {'status':state['status'], 'directory':str(output),
                      'publication':str(output/'publication.json') if state['status']=='completed' else None}
        else:
            with aliyun_bench.campaign_connections() as connection_for:
                connection = connection_for(plan['host'])
                if action == 'dispatch':
                    return {'plan':str(root/'plan.json'), 'launcher':controller.dispatch(plan,connection)}
                state = controller.status(plan,connection)
                if action == 'status':
                    return state
                if state.get('status',{}).get('status') not in ('completed','failed'):
                    raise ValueError('build is still running; inspect build-status')
                result = controller.collect(plan,connection,output)
        if result['status']=='completed':
            result['artifacts'] = _bind(selected,output,verifier_receipt)
        return result
