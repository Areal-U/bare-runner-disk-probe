"""Verify independent owner pickup of the disk-probe transport fixture.

Supply the signed-in captures documented in receive_owner_draft.py plus
inventory.json (the complete run-specific Actions Artifact listing).
Specify the actual diagnostic run, reviewed head, slot-2 parent and claim.
Use the original owner's existing age identity on the owner side. Only a
diagnostic receipt is printed. Neither private reservation is modified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

import owner
import owner_apk as qc
import receive_owner_draft as draft
from receive_owner_zip import STEP, RETRY, inventory

SCHEMA = 'bare-personal-209-terminal-transport-trial-v1'
PACKAGE = 'org.barebrowser.transporttrial'
WORKFLOW = '.github/workflows/bare-disk-probe.yml'
BUILD = 'Compile on the reviewed normal entry and freeze its actual frontier'
GATE = 'Verify storage at terminal upload'
APK_BYTES = 675
APK_SHA256 = '5b4eceae7f2f90e41e801ac59ad08a74347e13a7d4d9c1d7035b7e2efd501f2b'
TRANSPORT_RECEIPT = 'bare-personal-209-diagnostic-cache-receipt-v1'


def verify_origin(d, ctx):
    run = qc.document(d/'run.json')
    qc.require(ctx['ordinal'] == 2 and run['id'] == ctx['run'] and run['run_attempt'] == 1 and
               run['head_sha'] == ctx['producer_sha'] and run['head_branch'] == owner.BRANCH and
               run['path'] == WORKFLOW and run['event'] == 'workflow_dispatch' and
               run['status'] == 'completed' and run['conclusion'] == 'success' and
               run['repository']['id'] == run['head_repository']['id'] == owner.REPO_ID and
               owner.owner_account(run['actor']), 'Wrong diagnostic run, revision or conclusion')
    worker = qc.document(d/'worker.json')
    for step in (STEP, RETRY):
        matches = [s['conclusion'] for s in worker['steps'] if s['name'] == step]
        qc.require(matches == ['skipped'], 'Original or retry APK upload ran or was not recorded')
    name = 'Compile APK slot 2'
    denial = draft.job_note(worker, d/'worker.log', ctx, name, GATE, 'R209_TRIAL_TERMINAL_GATE_DENIED',
                            conclusions=('success','failure'))
    qc.require(denial == 'total=21 visible=20', 'Missing confirmed terminal inventory denial')
    rows = inventory(qc.document(d/'inventory.json'))
    control = f"r209-{ctx['run']}-a1-s02-"
    names = [r['name'] for r in rows]
    qc.require(all(r['workflow_run']['id'] == ctx['run'] and r['workflow_run']['head_sha'] == ctx['producer_sha']
                   and r['workflow_run']['repository_id'] == r['workflow_run']['head_repository_id'] == owner.REPO_ID
                   for r in rows) and all(names.count(control+k)==1 for k in ('descriptor','key')) and
               f"bare-personal-209-owner-{ctx['run']}-a1-s2" not in names,
               'Incomplete or foreign control receipts, or original APK Artifact exists')
    return json.loads(draft.job_note(worker, d/'worker.log', ctx, name, BUILD, 'R209_TRIAL_TERMINAL'))


def verify_clear(tarpath, ctx, producer):
    qc.require(0 < tarpath.stat().st_size <= APK_BYTES + 65536, 'Oversized diagnostic tar')
    members = {}
    with tarfile.open(tarpath, mode='r:') as tar:
        for entry in tar:
            limit = {'terminal-trial.json': 4096, 'transport-fixture.apk': APK_BYTES}.get(entry.name, 0)
            qc.require(entry.name not in members and entry.isreg() and not entry.sparse and 0 < entry.size <= limit,
                       'Invalid or duplicate diagnostic tar member')
            members[entry.name] = tar.extractfile(entry).read()
    qc.require(set(members) == {'terminal-trial.json','transport-fixture.apk'}, 'Incomplete diagnostic tar')
    apk = members['transport-fixture.apk']
    qc.require(len(apk) == APK_BYTES and hashlib.sha256(apk).hexdigest() == APK_SHA256,
               'Decrypted diagnostic APK differs from the frozen compiled fixture')
    expected = dict(schema=SCHEMA, origin=ctx, apk_sha256=APK_SHA256, apk_bytes=APK_BYTES, package=PACKAGE)
    qc.require(qc.encode(producer) == qc.encode(expected) and qc.encode(json.loads(members['terminal-trial.json'])) ==
               qc.encode(expected), 'Decrypted fixture differs from captured physical producer')
    return expected


def take(args):
    ctx = qc.origin(args)
    producer = verify_origin(args.inputs, ctx)
    stem = f"trial-r209-{ctx['run']}-a1-s02-"
    facts, seal, cipher = draft.read_transfer(args.inputs, ctx, stem, TRANSPORT_RECEIPT)
    qc.require(seal['bytes'] <= APK_BYTES + 131072, 'Oversized diagnostic ciphertext')
    with tempfile.TemporaryDirectory() as d:
        tarpath = Path(d)/'fixture.tar'
        subprocess.run(['age', '-d', '-i', str(args.identity), '-o', str(tarpath), str(cipher)],
                       check=True, timeout=45)
        clear = verify_clear(tarpath, ctx, producer)
    return dict(schema='bare-personal-209-terminal-trial-owner-readback-v1',
                **facts, apk_sha256=clear['apk_sha256'], apk_bytes=clear['apk_bytes'])


if __name__ == '__main__':
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('inputs','identity'):
        p.add_argument('--'+key, type=Path, required=True)
    for key in ('run','slot','claim'):
        p.add_argument('--'+key, type=int, required=True)
    for key in ('head','parent'):
        p.add_argument('--'+key, required=True)
    print(json.dumps(take(p.parse_args()), sort_keys=True))
