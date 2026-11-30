"""Physically restore the admitted S1 on a separate VM, without compiling or publishing."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'preflight28/bridge'), str(ROOT / 'preflight28/graph')]

import graph
import retained209
import s1_209_parent as original
from checkpoint209 import check_archive, digest, encode, identity, require

REMAINING = 50282


def check_admission(env):
    expected = {
        'BARE_GENERATION': '2.0.9', 'R28_SLOT': '2', 'R28_PARENT_RUN': str(original.RUN),
        'R28_PARENT_MANIFEST': str(original.MANIFEST), 'R28_PARENT_MANIFEST_SHA': original.MANIFEST_SHA,
        'R28_PARENT_SHA': original.SHA, 'R28_PARENT_IDENTITY': original.IDENTITY,
        'R209_GENESIS': original.GENESIS,
    }
    require(all(env.get(key) == value for key, value in expected.items()),
            'Restore trial differs from the independently admitted predecessor')
    require(env['R28_HEAD_SHA'] == env['GITHUB_SHA'], 'Restore trial revision differs from checkout')
    original.verify_checkout(env['GITHUB_SHA'])


def fetch(stage):
    import normal
    import owner

    check_admission(os.environ)
    require(normal.parent_read_run() == original.RUN, 'Wrong physical origin')
    api = owner.PagedOwnerDraft(normal.b.auth_api())
    run_id = int(os.environ['GITHUB_RUN_ID'])
    run = api.metadata(f'{api.BASE}/actions/runs/{run_id}/attempts/1')
    require(run['id'] == run_id and run['run_attempt'] == 1 and run['head_sha'] == os.environ['GITHUB_SHA'],
            'Restore trial run identity differs')
    claim = owner.parent_run(api, api.draft(owner.RELEASE_ID), original.SELECTOR, os.environ['GITHUB_SHA'],
                             original.GENESIS, run_id, owner.instant(run['created_at']), require_unclaimed=True)
    require(claim == original.CLAIM, 'Restore trial parent claim differs')
    record = normal.get_manifest(original.MANIFEST, original.MANIFEST_SHA, 1, run_id=original.RUN)
    original.verify_manifest(record)
    stage.mkdir(mode=0o700)
    try:
        require(shutil.disk_usage(stage).free >= original.SIZE + 20 * 1024**3, 'Insufficient restore space')
        archive = stage / 'parent.tar.zst'
        with archive.open('xb') as stream:
            for part in record['parts']:
                api.download(part['id'], part['bytes'], part['sha256'], stream)
        require(archive.stat().st_size == original.SIZE and digest(archive) == original.SHA,
                'Physical Draft download differs from the admitted archive')
        (stage / 'parent.json').write_bytes(encode(record))
        print(f'R209_TRIAL_PRIVATE_DOWNLOAD claim={claim} manifest={original.MANIFEST} part={original.PART} '
              f'bytes={original.SIZE} sha256={original.SHA}', flush=True)
    except BaseException:
        shutil.rmtree(stage)
        raise


def restore(stage):
    require(not os.environ.get('GH_TOKEN') and not os.environ.get('GITHUB_TOKEN'),
            'Restore must run without repository credentials')
    check_admission(os.environ)
    require(stage.is_dir() and not stage.is_symlink(), 'Missing private restore directory')
    try:
        manifest = json.loads((stage / 'parent.json').read_bytes())
        original.verify_manifest(manifest)
        archive = stage / 'parent.tar.zst'
        proof = check_archive(archive, manifest)
        require(proof['remaining'] == REMAINING and proof['next_has_headroom'] is True,
                'Retained frontier or headroom differs')
        # No files are extracted until the ordinary checker has consumed every tar member.
        with tempfile.TemporaryDirectory(dir=stage, prefix='restored-') as temp:
            subprocess.run(['tar', '--zstd', '--extract', '--no-same-owner', '--same-permissions',
                            '--delay-directory-restore', '-f', str(archive)], check=True, cwd=temp)
            out = Path(temp) / 'out/Bare'
            state = out / '.r209'
            tree = retained209.content(retained209.source_rows(out))
            require(tree == proof['retained']['tree'], 'Extracted paths, modes or contents differ')
            require(digest(state / 'proof.json') == manifest['proof_sha']
                    and identity(proof) == manifest['identity'], 'Extracted proof differs')
            require(digest(state / 'inputs.gz') == proof['inputs']
                    and digest(state / 'git-heads.json') == proof['git_heads']
                    and graph.fixed_graph(out) == proof['graph'], 'Extracted inputs or build graph differ')
            frontier = state / 'frontier.json'
            require(digest(frontier) == proof['plan'] and len(json.loads(frontier.read_bytes())) == REMAINING,
                    'Extracted target frontier differs')
            print(f'R209_TRIAL_PHYSICAL_RESTORE manifest={original.MANIFEST} identity={original.IDENTITY} '
                  f'retained_entries={tree["entries"]} retained_sha256={tree["sha256"]} '
                  f'graph_sha256={proof["graph"]} recorded_inputs_sha256={proof["inputs"]} '
                  f'frontier_sha256={proof["plan"]} stored_remaining={REMAINING}', flush=True)
    finally:
        shutil.rmtree(stage)


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) != 2 or sys.argv[1] not in ('fetch', 'restore'):
        raise SystemExit('Expected fetch or restore')
    {'fetch': fetch, 'restore': restore}[sys.argv[1]](Path(os.environ['RUNNER_TEMP']) / 'r209-restore-trial')
