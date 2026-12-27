#!/usr/bin/env python3
"""Package one Linux unified release, then bind it to the controller's verifier."""
import argparse
import json
import os
from pathlib import Path
import tempfile

import campaign_execute
import common_artifact
import common_cloud_build
import compact_campaign
import counterpart_artifacts
import unified_publication


def pack(receipt, output):
    receipt = Path(receipt).resolve(strict=True)
    output = Path(output).resolve()
    products, stamp = counterpart_artifacts.verify_receipt(receipt, 'delugi')
    if (stamp['format'] != counterpart_artifacts.UNIFIED_FORMAT or stamp['profile'] != 'release'
            or 'host: x86_64-unknown-linux-gnu' not in stamp['rustc'].splitlines()):
        raise ValueError('package a unified Linux x86_64 release build')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        pub = common_artifact.create(products['node'], receipt, Path(tmp)/'common', counterpart_artifacts.ROOT)
        common_artifact.verify(Path(tmp)/'common/bundle', host=True, original_archive=pub['archive'],
                               archive_sha256=pub['sha256'])
        archive = output/'common-node.tar.gz'
        Path(pub['archive']).rename(archive)
    manifest = {'schema': 1, 'kind': 'unified-sweep-release', 'sources_sha256': compact_campaign.digest(stamp['sources']),
                'receipt_sha256': counterpart_artifacts.digest(receipt), 'common': dict(pub, archive=archive.name),
                'native_suffix': common_cloud_build.NATIVE_SUFFIX, 'native': {}}
    for profile in sorted(campaign_execute.NATIVE_ROLES):
        item = unified_publication.package(receipt, profile, output/(profile+manifest['native_suffix']))
        manifest['native'][profile] = item['sha256']
    if manifest['receipt_sha256'] != counterpart_artifacts.digest(receipt):
        raise ValueError('build receipt changed during packaging')
    _new_json(output/'index.json', manifest)
    return manifest


def _new_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent) as tmp:
        json.dump(data, tmp, indent=2, sort_keys=True)
        tmp.write('\n')
        tmp.flush()
        os.link(tmp.name, path)


def bind(directory, verifier_receipt, output):
    directory, output = Path(directory).resolve(strict=True), Path(output).absolute()
    index = campaign_execute.read(directory/'index.json')
    verifier_receipt = Path(verifier_receipt).resolve(strict=True)
    products, stamp = counterpart_artifacts.verify_receipt(verifier_receipt, 'delugi')
    if (index['schema'] != 1 or index['kind'] != 'unified-sweep-release'
            or set(index['native']) != set(campaign_execute.NATIVE_ROLES)
            or stamp['format'] != counterpart_artifacts.UNIFIED_FORMAT
            or compact_campaign.digest(stamp['sources']) != index['sources_sha256']):
        raise ValueError('incomplete release or controller source mismatch')
    common = dict(index['common'], archive=str(directory/'common-node.tar.gz'))
    with tempfile.TemporaryDirectory() as tmp:
        extracted = Path(tmp)/'common'
        common_artifact.extract(common['archive'], extracted, common['sha256'])
        common_artifact.verify(extracted)
        if counterpart_artifacts.digest(extracted/'build-receipt.json') != index['receipt_sha256']:
            raise ValueError('common publication differs from unified receipt')
    catalog = {}
    for profile, archive in common_cloud_build.native_archives(directory, index).items():
        sha = index['native'][profile]
        checked = unified_publication.validate(archive, profile)
        if checked['sha256'] != sha or checked['pin']['receipt_sha256'] != index['receipt_sha256']:
            raise ValueError('mixed unified releases or changed archive')
        catalog[profile] = {'unified_archive': str(archive), 'sha256': sha}
    publication = output.with_name(output.name + '.' + common['sha256'] + '.publication.json')
    if not publication.exists():
        _new_json(publication, common)
    if campaign_execute.read(publication) != common:
        raise ValueError('existing publication changed')
    catalog['common'] = {'publication': str(publication), 'local_verifier': {
        'binary': str(products['node']), 'build_receipt': str(verifier_receipt)}}
    campaign_execute.validate_artifacts({'protocols': list(compact_campaign.ALL_PROTOCOLS)}, catalog)
    _new_json(output, catalog)
    return {'catalog': str(output), 'profiles': list(compact_campaign.ALL_PROTOCOLS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    package = actions.add_parser('pack', help='run on the Linux build host')
    package.add_argument('--receipt', required=True, type=Path)
    package.add_argument('--output', required=True, type=Path)
    install = actions.add_parser('bind', help='validate on the controller before provisioning')
    install.add_argument('--directory', required=True, type=Path)
    install.add_argument('--verifier-receipt', required=True, type=Path)
    install.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = (pack(args.receipt, args.output) if args.action == 'pack'
              else bind(args.directory, args.verifier_receipt, args.output))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
