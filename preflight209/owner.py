"""Bind one 2.0.10 production attempt to the prior, independently acknowledged owner ticket."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'preflight28' / part) for part in ('control', 'bridge')]
from admission import PagedOwnerDraft, RELEASE_ID, REPO, REPO_ID, admit, encode, require
import storage_admission as storage
import recovery210 as recovery
import retry210
import s5_recovery210 as s5

BRANCH = 'bare-coexist-v2.0.10'
WORKFLOW = '.github/workflows/bare-checkpoint-transfer.yml'
VERSION = '2.0.10'
UPSTREAM = 'a0765154d82db7a521e22774a4ad6c4143543582'
CERT = '8e15b0c83367964534fa7bf48999605263f4d9099d79d4134dccd0749a92cd13'
RECIPIENT = 'age1t69raxytlqula36e8w0tm6p3ezt49ztwnrtz8k57h6mvpwfguy7sjmr4yx'
# Bind the three reserved private IDs without placing the owner's private links in public source.
DESTINATION_HASH = 'fe178994277527150a0cd06a2f27add7216d9346d4c7d8b01ab4b4fdef5e6644'
OWNER_WORK_SHA = '8cf985703c76af91aa72d542635fdb3d8c2fd80134db5e115cb38da3bb3f7c95'
PICKUP_MODE = 'ordinary-message-in-existing-owner-work'
CAMPAIGN = 'bare-personal-210'
CLAIM = CAMPAIGN + '-origin-claim.json'
OWNER = {'id': 292261483, 'login': 'Areal-U'}
CEILING = 48 * 1024 ** 3
SEGMENT = 350 * 60
TAIL = 77 * 60


def instant(text):
    require(isinstance(text, str) and text.endswith('Z'), 'Expected UTC service timestamp')
    return datetime.fromisoformat(text.removesuffix('Z') + '+00:00')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def owner_account(user):
    return isinstance(user, dict) and all(user.get(k) == v for k, v in OWNER.items())


def pick(receipt, fields):
    require(all(k in receipt for k in fields), 'Missing ticket/acknowledgement fields')
    return {k: receipt[k] for k in fields}


def doc(api, release, name, aid, digest, created, *, producer_claim=False):
    require((aid == 'lookup' or (type(aid) is int and aid > 0)) and isinstance(digest, str) and
            re.fullmatch('[0-9a-f]{64}', digest), 'Invalid immutable owner document selector or digest')
    rows = [a for a in release['assets'] if a['name'] == name]
    require(len(rows) == 1, 'Missing or duplicate owner document')
    row = rows[0]
    # The binder writes the origin claim with GITHUB_TOKEN. Owner-authored
    # tickets and ACKs use the independent personal identity.
    uploader = row['uploader']
    from_ci = producer_claim and name in (CLAIM, claim_name(recovery.SELECTOR, head=retry210.HEAD),
                                         claim_name(recovery.SELECTOR), claim_name(s5.SELECTOR)) and (
        uploader.get('login'), uploader.get('id')) == ('github-actions[bot]', 41898282)
    require(type(row['id']) is int and row['id'] > 0 and (aid == 'lookup' or aid == row['id']) and type(row['size']) is int and 0 < row['size'] <= 16 * 1024 and
            (from_ci if producer_claim else owner_account(uploader)) and instant(row['created_at']) <= created,
            'Wrong owner document, source or timing')
    aid = row['id']  # Resolved service ID is persisted in the immutable claim, including name+digest selection.
    api.asset_info(release, name, row['size'], digest, aid)
    raw = io.BytesIO()
    api.download(aid, row['size'], digest, raw)
    require(len(raw.getvalue()) == row['size'] and sha(raw.getvalue()) == digest, 'Unconfirmed private document bytes')
    return aid, json.loads(raw.getvalue())


def validate_identity(env, event, run, head):
    require(env['GITHUB_REPOSITORY'] == REPO and env['GITHUB_REF'] == 'refs/heads/' + BRANCH and
            env['GITHUB_RUN_ATTEMPT'] == '1' and env['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and
            env['GITHUB_WORKFLOW_REF'] == f'{REPO}/{WORKFLOW}@refs/heads/{BRANCH}' and
            env['BARE_GENERATION'] == VERSION and
            run['id'] == int(env['GITHUB_RUN_ID']) and run['run_attempt'] == 1 and run['head_branch'] == BRANCH and
            run['head_sha'] == head and run['path'] == WORKFLOW and run['event'] == 'workflow_dispatch' and
            run['repository']['id'] == run['head_repository']['id'] == event['repository']['id'] == REPO_ID and
            owner_account(run['actor']) and owner_account(event['sender']) and event['inputs']['mode'] == 'build-apk',
            'Foreign physical run, ref, attempt or event')


def resume_input(event):
    return s5.selector(event['inputs'].get('resume'))


def claim_source(resume, head):
    if encode(resume) == encode(s5.SELECTOR):
        return s5.RUN
    require(encode(resume) == encode(recovery.SELECTOR), 'Unknown external checkpoint')
    return retry210.claim_source(head)


def ticket_name(head, resume):
    suffix = f'-after-{claim_source(resume, head)}' if resume else ''
    return f'{CAMPAIGN}-{head}{suffix}-ticket.json'


def claim_name(resume, *, head=None):
    return f'{CAMPAIGN}-after-{claim_source(resume, head)}-claim.json' if resume else CLAIM


def claim_lineage(resume, head):
    if resume is None:
        return {}
    if claim_source(resume, head) == s5.RUN:
        require(head not in s5.HEADS, 'A historical production head cannot consume S5')
        return dict(resume=resume, prior_claim_asset_id=s5.CLAIM, prior_claim_sha=s5.CLAIM_SHA)
    fields = dict(resume=resume, **recovery.PARENT_CLAIM_FIELDS)
    if head != retry210.HEAD:
        fields['replaces'] = retry210.PROOF
    return fields


def check_scope(resume, head, *records):
    require(all(encode(r.get('resume')) == encode(resume) for r in records),
            'Different owner registration checkpoint')
    if resume and claim_source(resume, head) == s5.RUN:
        lineage = claim_lineage(resume, head)
        for record in records:
            prior = {k:record[k] for k in ('prior_claim_asset_id','prior_claim_sha') if k in record}
            require('replaces' not in record, 'S5 recovery contains an obsolete replacement field')
            require(not prior or encode(dict(resume=resume, **prior)) == encode(lineage), 'Wrong S5 predecessor claim')
    else:
        retry210.check_scope(resume, head, *records)


def holder_fields(head, genesis, rid, ticket_id, ticket_sha, ack_id, ack_sha, nonce):
    return dict(schema=1, campaign=CAMPAIGN, repository_id=REPO_ID, workflow=WORKFLOW, branch=BRANCH,
                head=head, genesis=genesis, release_id=RELEASE_ID, origin_run=rid, producer_attempt=1,
                ticket_asset_id=ticket_id, ticket_sha=ticket_sha, collector_ack_asset_id=ack_id,
                collector_ack_sha=ack_sha, registration_nonce=nonce,
                destination_commitment=DESTINATION_HASH, recipient=RECIPIENT)


def validate_route(ticket, ack, *, head, genesis, created, now, resume, terminal_delivery=False):
    expected = dict(schema=1, campaign=CAMPAIGN, repository_id=REPO_ID, release_id=RELEASE_ID,
                    workflow=WORKFLOW, branch=BRANCH, head=head, genesis=genesis, bare_revision=UPSTREAM,
                    version_name=VERSION, version_code=802001015, package='org.barebrowser.personal',
                    abi='arm64-v8a', recipient=RECIPIENT, final_certificate_sha256=CERT,
                    artifact_ceiling_bytes=CEILING, storage_policy=storage.POLICY)
    require(all(ticket.get(k) == ack.get(k) == v for k, v in expected.items()),
            'Owner registration does not bind the fixed production head, inputs, product and free storage policy')
    require('resume' in ticket and 'resume' in ack and ticket['resume'] == ack['resume'] == resume,
            'Different continuation or an old claim used as a production origin')
    require(resume is None or (head != recovery.HEAD and genesis == recovery.GENESIS),
            'Wrong producer or build genesis for a checkpoint continuation')
    check_scope(resume, head, ticket, ack)
    if resume and claim_source(resume, head) == s5.RUN:
        from s5_owner210 import fixed_terms
        fixed_terms(ticket, ack)
    fields = ('destinations', 'registration_nonce', 'owner_receiver_work', 'pickup_mode',
              'pickup_reserve_seconds', 'expires_at', 'storage_valid_until')
    require(pick(ticket, fields) == pick(ack, fields), 'Independent owner acknowledgement or destination differs')
    require(ack.get('state') == 'collector-read-back-owner-reservation' and
            re.fullmatch('[0-9a-f]{32,64}', ticket['registration_nonce']) and
            ticket['pickup_mode'] == PICKUP_MODE and
            sha(ticket['owner_receiver_work'].encode('utf-8')) == OWNER_WORK_SHA and
            all(not any(k in doc for k in ('collector_registration_id', 'poll_seconds', 'pickup_retry_seconds'))
                for doc in (ticket, ack)) and
            sha(encode(ticket['destinations'])) == DESTINATION_HASH, 'Different receiving registration or reserved IDs')
    require(instant(ack['observed_at']) <= instant(ticket['issued_at']) <= created <= now,
            'Owner ticket/ACK was not issued before physical dispatch')
    # Allow time for direct notification and a retry. Neither event is scheduled by this workflow.
    reserve = ack['pickup_reserve_seconds']
    require(type(reserve) is int and 3 * 3600 <= reserve <= 86400, 'Insufficient owner pickup and retry window')
    end = min(instant(ticket['expires_at']), instant(ack['valid_until']))
    compute = 0 if terminal_delivery else SEGMENT
    return int((end - timedelta(seconds=compute + TAIL + reserve)).timestamp())


def bind(api, env, event, ticket_id, ticket_sha, genesis, *, verify_only=False, terminal_delivery=False, clock=None):
    require(not terminal_delivery or verify_only, 'Terminal recovery must only read the existing claim')
    storage_time = None if clock is None else clock().timestamp()
    clock = clock or (lambda: datetime.now(timezone.utc))
    head, rid = env['GITHUB_SHA'], int(env['GITHUB_RUN_ID'])
    require(bool(re.fullmatch('[0-9a-f]{40}', head)) and bool(re.fullmatch('[0-9a-f]{64}', genesis)), 'Malformed head/genesis')
    run = api.metadata(f'{api.BASE}/actions/runs/{rid}/attempts/1')
    validate_identity(env, event, run, head)
    created = instant(run['created_at'])
    resume = resume_input(event)
    if resume:
        require(head not in s5.HEADS and rid not in s5.ORIGINS,
                'Historical runs cannot create or read the replacement claim')
    release = api.draft(RELEASE_ID)
    ticket_id, ticket = doc(api, release, ticket_name(head, resume), ticket_id, ticket_sha, created)
    ack_id, ack_sha, nonce = ticket['collector_ack_asset_id'], ticket['collector_ack_sha'], ticket['registration_nonce']
    ack_id, ack = doc(api, release, f'{CAMPAIGN}-ack-{nonce}.json', ack_id, ack_sha, created)
    latest = validate_route(ticket, ack, head=head, genesis=genesis, created=created, now=clock(), resume=resume,
                            terminal_delivery=terminal_delivery)
    ceiling, until = storage.policy(ticket, ack)
    cfg = dict(env, R28_STORAGE_CEILING=str(ceiling), R28_STORAGE_UNTIL=str(until))
    def window():
        t = clock().timestamp()
        retention = TAIL if terminal_delivery else SEGMENT + storage.JOURNAL_TAIL + storage.JOURNAL_DAYS * storage.DAY
        require(t <= latest and t <= until - retention, 'The authenticated coverage is too short for this operation and pickup')
    window()
    if terminal_delivery:
        # The origin's sealed bytes go directly to the owner Draft. Its writer checks
        # real room before each deposit. No new compute, Actions artifact or journal.
        storage.public_host(api.metadata(api.BASE), cfg.get('RUNNER_ENVIRONMENT'))
    else:
        storage.draft_room(release, cfg, claim=not verify_only)
        from checkpoint_packets import max_draft_assets
        require(len(release['assets']) + max_draft_assets() + (0 if verify_only else 2) <= 1000,
                'Private Draft cannot hold the sealed transfer and its verified canonical checkpoint')
        for index, pause in enumerate((0, 8, 16)):
            if pause:
                time.sleep(pause)
                window()
            try:
                storage.admit(api.metadata, cfg, storage.lease_size(cfg), 1, stage='lease', lead=SEGMENT, now=storage_time)
                break
            except storage.StorageUnconfirmed as error:
                if index == 2 or 'inventory' not in str(error).lower():
                    raise
                print(f'Owner admission read {index+1}: {error}; requiring a new full inventory', flush=True)

    holder = holder_fields(head, genesis, rid, ticket_id, ticket_sha, ack_id, ack_sha, nonce)
    holder.update(claim_lineage(resume, head))

    def before_write():
        if resume:
            from s5_owner210 import before_claim
            before_claim(api, api.draft(RELEASE_ID), ticket, ack, ticket_id, ticket_sha, ack_id, created)
        window()

    window()
    claim = admit('recover' if verify_only else 'compute', holder, api, name=claim_name(resume, head=head),
                  before_write=before_write)
    if resume:
        row = api.metadata(f'{api.BASE}/releases/assets/{claim}')
        raw = encode(holder)
        require((row['id'], row['name'], row['state'], row['size'], row['digest']) ==
                (claim, claim_name(resume, head=head), 'uploaded', len(raw), 'sha256:'+sha(raw)) and
                (row['uploader']['login'],row['uploader']['id']) == ('github-actions[bot]',41898282) and
                created <= instant(row['created_at']) <= clock(), 'The immutable claim is not from this CI run')
    window()
    return dict(claim=claim, claim_asset_id=claim, latest_start=latest, storage_ceiling=ceiling,
                storage_until=until, draft_id=RELEASE_ID, ticket_asset_id=ticket_id, collector_ack_asset_id=ack_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('bind', 'lease', 'delivery'))
    parser.add_argument('--ticket-id', required=True, help='Physical ID, or lookup by unique prior name and verified SHA-256')
    parser.add_argument('--ticket-sha', required=True)
    parser.add_argument('--genesis', required=True)
    args = parser.parse_args()
    # Reuse the immutable owner Draft transport without treating any old archive/claim as a new production parent.
    sys.path.insert(0, str(ROOT / 'preflight28' / 'transport'))
    import prepare
    prepare.stage_tools()
    import transfer
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    selector = 'lookup' if args.ticket_id == 'lookup' else int(args.ticket_id)
    outputs = bind(PagedOwnerDraft(transfer), os.environ, event, selector, args.ticket_sha, args.genesis,
                   verify_only=args.mode != 'bind', terminal_delivery=args.mode == 'delivery')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
        for key, value in outputs.items():
            print(f'{key}={value}', file=out)
    print(f'Confirmed 2.0.10 registration for run {os.environ["GITHUB_RUN_ID"]}, ticket {outputs["ticket_asset_id"]}, '
          f'ACK {outputs["collector_ack_asset_id"]}, claim {outputs["claim"]}')


if __name__ == '__main__':
    main()
