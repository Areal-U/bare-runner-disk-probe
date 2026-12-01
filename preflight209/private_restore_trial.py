"""Physically restore the admitted S1 on a separate VM, without compiling or publishing."""
from collections import Counter
from itertools import groupby
import heapq
import json
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'preflight28/bridge'), str(ROOT / 'preflight28/graph')]

import input_state
import s1_209_parent as original
from checkpoint209 import digest, encode, require

original = original.pinned(int(os.environ.get('R28_PARENT_RUN') or original.RUN))
require(original is not None, 'Unreviewed physical restore origin')
REMAINING = original.REMAINING


def check_admission(env):
    expected = {
        'BARE_GENERATION': '2.0.9', 'R28_SLOT': str(original.ORDINAL + 1), 'R28_PARENT_RUN': str(original.RUN),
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
    record = normal.get_manifest(original.MANIFEST, original.MANIFEST_SHA, original.ORDINAL, run_id=original.RUN)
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
        print(f'R209_TRIAL_PRIVATE_DOWNLOAD claim={claim} manifest={original.MANIFEST} parts={[p["id"] for p in record["parts"]]} '
              f'bytes={original.SIZE} sha256={original.SHA}', flush=True)
    except BaseException:
        shutil.rmtree(stage)
        raise


def input_key(row):
    # Both the stored manifest and the live input walker put children before directories.
    return (row[0], tuple((0, part) for part in Path(row[1]).parts) + ((1, ''),))


def differences(saved, current):
    """Read both complete streams, keeping additions/removals from shifting the comparison."""
    tagged = heapq.merge(((row, 'saved') for row in saved), ((row, 'current') for row in current),
                         key=lambda item: input_key(item[0]))
    total = Counter()
    changes = Counter()
    examples = []
    for _, grouped in groupby(tagged, lambda item: input_key(item[0])):
        items = list(grouped)
        pair = {side: row for row, side in items}
        require(len(pair) == len(items), 'Repeated source input in diagnostic')
        total.update(pair.keys())
        if len(pair) == 1:
            change = 'missing' if 'saved' in pair else 'extra'
        else:
            old, new = pair['saved'], pair['current']
            fields = [key for i, key in ((2, 'kind'), (3, 'mode'), (5, 'value')) if old[i] != new[i]]
            if not fields:
                continue
            change = '+'.join(fields)
        changes[change] += 1
        if len(examples) < 24:
            row = items[0][0]
            # Show paths and regular-file metadata, never file bytes or symlink targets.
            evidence = {side: dict(kind=r[2], mode=r[3], size_sha256=r[5] if r[2] == 'file' else None)
                        for side, r in pair.items()}
            examples.append(dict(root=row[0], path=row[1], change=change, evidence=evidence))
    return dict(scanned=total, differences=changes, examples=examples)


def trial_input():
    import segment
    require(Path.cwd() == segment.SRC and not os.environ.get('GH_TOKEN') and not os.environ.get('GITHUB_TOKEN'),
            'Verification requires the ordinary source root without repository credentials')
    manifest = json.loads((segment.WORK / 'parent.json').read_bytes())
    original.verify_manifest(manifest)
    proof_path = segment.STATE / 'proof.json'
    require(digest(proof_path) == manifest['proof_sha'], 'Restored proof differs from the admitted S1')
    proof = json.loads(proof_path.read_bytes())
    inputs = segment.STATE / 'inputs.gz'
    require(digest(inputs) == proof['inputs'], 'Restored inputs differ from the admitted S1')
    return segment, proof, inputs


def diagnose_inputs():
    _, _, inputs = trial_input()
    fresh = (row for row, _ in input_state.inputs(input_state.checkpoint.ROOTS))
    report = differences(input_state.rows(inputs), fresh)
    print('R209_SOURCE_DIAGNOSTIC ' + json.dumps(report, sort_keys=True), flush=True)


def check_prepared():
    segment, proof, _ = trial_input()
    measured = segment.WORK / 'before.json'
    require(digest(measured) == proof['plan'] and len(json.loads(measured.read_bytes())) == proof['remaining'] == REMAINING,
            'Actual Siso target frontier differs from the saved checkpoint')
    require((segment.WORK / 'graph').read_text() == proof['graph'], 'Actual prepared build graph differs')
    parts = [p[0] for p in original.PARTS] if hasattr(original, 'PARTS') else [original.PART]
    print(f'R209_TRIAL_SOURCE_RESTORE manifest={original.MANIFEST} parts={parts} '
          f'identity={original.IDENTITY} retained_entries={proof["retained"]["tree"]["entries"]} '
          f'inputs_sha256={proof["inputs"]} graph_sha256={proof["graph"]} '
          f'frontier_sha256={proof["plan"]} actual_remaining={REMAINING}', flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['fetch']:
        fetch(Path(os.environ['RUNNER_TEMP']) / 'r209-restore-trial')
    elif sys.argv[1:] == ['diagnose-inputs']:
        diagnose_inputs()
    elif sys.argv[1:] == ['check-prepared']:
        check_prepared()
    else:
        raise SystemExit('Expected fetch, diagnose-inputs or check-prepared')
