"""Bind a fresh Bare Personal campaign to the exact dispatch and source lock."""
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preflight28/bridge'))
import bridge
from checkpoint209 import digest, require, valid_hex

REFS = {
    'build-apk': 'refs/heads/bare-coexist-v2.0.10',
    'verify-inputs': 'refs/heads/bare-personal-2.0.10-preflight.1',
}
WORKFLOW = '.github/workflows/bare-checkpoint-transfer.yml'


def dispatch(env, event):
    inputs = event['inputs']
    mode = inputs['mode']
    ref = REFS.get(mode)
    require(ref and env['GITHUB_REF'] == ref and
            env.get('R209_MODE', mode) == mode and
            env['GITHUB_WORKFLOW_REF'] == f'{bridge.REPO}/{WORKFLOW}@{ref}' and
            env['GITHUB_REPOSITORY'] == event['repository']['full_name'] == bridge.REPO and
            event['repository']['id'] == 1450926240 and
            env['GITHUB_ACTOR'] == event['sender']['login'] == 'Areal-U' and
            event['sender']['id'] == 292261483 and env['BARE_GENERATION'] == '2.0.10' and
            env['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and env['GITHUB_RUN_ATTEMPT'] == '1' and
            re.fullmatch(r'[0-9a-f]{40}', env['GITHUB_SHA']) and
            env.get('R28_HEAD_SHA', env['GITHUB_SHA']) == env['GITHUB_SHA'],
            'Unexpected dispatch, source generation, head or workflow')
    require(not inputs.get('resume') and not env.get('R209_RESUME') and not env.get('R28_PARENT_RUN'),
            'This campaign starts cold and only advances from its own certified slot')
    if mode == 'verify-inputs':
        require(not any(inputs.get(k) for k in ('ticket_id', 'ticket_sha', 'owner_alias_sha')),
                'Source verification cannot consume owner ticket or reservation inputs')
    return mode


def start():
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    dispatch(os.environ, event)
    genesis = digest(Path(__file__).with_name('upstream-lock.json'))
    bridge.output(genesis=genesis, ordinal=1, parent=genesis, parent_identity=genesis,
                  origin='', manifest='', manifest_sha='')


def certify():
    w = os.environ
    if w['WORKER'] == 'apk':
        via_private = (w.get('PRIVATE_RECEIPT','').isdigit() and valid_hex(w.get('RECEIPT_SHA')) and w.get('CIPHER_ID','').isdigit())
        primary = w['TERMINAL'].isdigit()
        require(primary != via_private and w['PEER'] == 'apk' and w['READBACK'] == 'false',
                'Terminal requires the matching encrypted artifact and publisher stop')
        bridge.output(kind='apk',artifact=w['TERMINAL'] if primary else w['PRIVATE_RECEIPT'])
        print('R209_TERMINAL', 'encrypted Artifact '+w['TERMINAL'] if primary else
              'private Draft receipt '+w['PRIVATE_RECEIPT']+' sha256='+w['RECEIPT_SHA'])
    else:
        require(w['WORKER'] == 'checkpoint' and w['PEER'] == 'candidate' and w['READBACK'] == 'true'
                and w['ADVANCED'] == 'true' and w['HEADROOM'] in ('true','false') and w['HEADROOM'] == w['WRITER_HEADROOM']
                and w['MANIFEST'].isdigit() and
                all(valid_hex(w[k]) for k in ('MANIFEST_SHA','PARENT','IDENTITY')),
                'Checkpoint requires complete independent private receipt')
        bridge.output(kind='checkpoint' if w['HEADROOM']=='true' else 'saved-capacity-limit',manifest=w['MANIFEST'],manifest_sha=w['MANIFEST_SHA'],
                   parent=w['PARENT'],parent_identity=w['IDENTITY'])


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'guard':
        mode = dispatch(os.environ, json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes()))
        require(mode == sys.argv[2], 'Worker operation differs from dispatch mode')
    else:
        {'start': start, 'certify': certify}[sys.argv[1]]()
