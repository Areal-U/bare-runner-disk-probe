"""Bind a fresh Bare Personal campaign to the exact dispatch and source lock."""
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preflight28/bridge'))
import bridge
import s5_recovery210 as recovery
from checkpoint209 import digest, require, valid_hex

REFS = {
    'build-apk': 'refs/heads/bare-coexist-v2.0.10',
    'verify-inputs': 'refs/heads/bare-personal-2.0.10-preflight.1',
    'verify-checkpoint': recovery.REVIEW_REF,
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
    resume = recovery.selector(inputs.get('resume'))
    if env.get('R209_RESUME'):
        require(recovery.selector(env['R209_RESUME']) == resume, 'Different event and job continuation')
    if resume:
        require(mode in ('build-apk', 'verify-checkpoint') and env['GITHUB_SHA'] not in recovery.HEADS and
                env.get('GITHUB_RUN_ID') not in tuple(map(str,recovery.ORIGINS)), 'Invalid S5 recovery dispatch')
        if env.get('R28_SLOT'):
            require(re.fullmatch(r'[1-9][0-9]?', env['R28_SLOT']) and int(env['R28_SLOT']) >= recovery.ORDINAL+1,
                    'The S5 continuation must start after the retained slot')
    parent = env.get('R28_PARENT_RUN')
    require(not parent or (resume and mode == 'build-apk' and parent == str(recovery.RUN) and
            env.get('R28_SLOT') == str(recovery.ORDINAL+1)), 'Unexpected cross-run checkpoint')
    if mode == 'verify-inputs':
        require(not any(inputs.get(k) for k in ('resume', 'ticket_id', 'ticket_sha', 'owner_alias_sha')),
                'Source verification cannot consume an owner reservation or external checkpoint')
    if mode == 'verify-checkpoint':
        require(resume and re.fullmatch('[0-9a-f]{64}', inputs.get('owner_alias_sha') or '') and
                not any(inputs.get(k) for k in ('ticket_id', 'ticket_sha', 'preflight_run_id')),
                'Private checkpoint verification requires the S5 selector and one owner Draft commitment')
    return mode


def start():
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    mode = dispatch(os.environ, event)
    resume = recovery.selector(event['inputs'].get('resume'))
    require(mode == 'verify-inputs' or resume, 'This production revision starts only from the retained S5')
    genesis = digest(Path(__file__).with_name('upstream-lock.json'))
    if resume:
        import recovery210_receipt
        require(genesis == recovery.GENESIS, 'Recovery inputs differ from the S5 origin')
        recovery.compatible_checkout(os.environ['GITHUB_SHA'])
        manifest = recovery210_receipt.accept(bridge.auth_api(), os.environ.get('R210_RECOVERY_RECEIPT', ''))
        bridge.output(genesis=genesis, ordinal=recovery.ORDINAL+1, parent=manifest['sha256'], parent_identity=manifest['identity'],
                      origin=recovery.RUN, manifest=recovery.MANIFEST, manifest_sha=recovery.MANIFEST_SHA)
        return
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
