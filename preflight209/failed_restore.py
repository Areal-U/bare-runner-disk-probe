"""Authorize one new claimant of the S1 whose first restore stopped before Siso."""
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
from urllib.parse import urlencode

import preserved_cold
import s1_209_parent as parent
from checkpoint209 import require

RUN = 46349244533
ORIGIN = json.loads(Path(__file__).with_name(f'failed-restore-{RUN}.json').read_bytes())
HEAD = ORIGIN['run']['head_sha']
CLAIM = 810997588
CLAIM_SHA = '03a564ca3366b0bfe7397a7199f0a28b1d730b7bd1cecafdcedd7667576ca086'
# The authenticated original ZIP contained only its 398-byte failed stop.
OUTCOME = 15346941986
OUTCOME_SHA = '83461956a8cddd00ff727a3d82619f7d96437d397bae60ead15c475a7b756463'
PROOF = dict(run=RUN, claim_asset_id=CLAIM, claim_sha256=CLAIM_SHA,
             outcome_artifact_id=OUTCOME, outcome_zip_sha256=OUTCOME_SHA)
PREVIOUS_NAME = f'bare-personal-209-after-{parent.RUN}-claim.json'
NAME = f'bare-personal-209-after-{RUN}-claim.json'


def applies(resume, head):
    return resume == parent.SELECTOR and head not in (parent.HEAD, HEAD)


def owner_proof(ticket, ack):
    require(ticket.get('failed_restore_origin') == ack.get('failed_restore_origin') == PROOF
            and ticket.get('intermediate_outcome_pickup') is True and ack.get('intermediate_outcome_pickup') is True,
            'Independent registration does not bind the failed restore, original outcome and pickup')
    require(datetime.fromisoformat(ack['observed_at']) >= datetime.fromisoformat(ORIGIN['run']['updated_at']),
            'Independent registration predates the closed restore')


def previous_claim(api, release):
    rows = [a for a in release['assets'] if a['name'] == PREVIOUS_NAME]
    require(len(rows) == 1, 'Missing or ambiguous consumed checkpoint claim')
    row = rows[0]
    require(row['id'] == CLAIM and row['digest'] == 'sha256:' + CLAIM_SHA and row['size'] == 1018
            and (row['uploader']['id'], row['uploader']['login']) == (41898282, 'github-actions[bot]'),
            'Wrong consumed checkpoint claim or uploader')
    api.asset_info(release, PREVIOUS_NAME, 1018, CLAIM_SHA, CLAIM)
    stream = io.BytesIO()
    api.download(CLAIM, 1018, CLAIM_SHA, stream)
    data = stream.getvalue()
    require(len(data) == 1018 and hashlib.sha256(data).hexdigest() == CLAIM_SHA, 'Consumed claim bytes differ')
    claim = json.loads(data)
    require(claim['origin_run'] == RUN and claim['producer_attempt'] == 1 and claim['head'] == HEAD
            and claim['prior_claim_asset_id'] == parent.CLAIM and claim['resume'] == parent.SELECTOR,
            'Consumed claim does not refer to the original checkpoint')
    return claim


def independent_registration(api, release, ticket, ack, load_doc, instant):
    previous = previous_claim(api, release)
    began = instant(ORIGIN['run']['created_at'])
    old_ticket_name = f'bare-personal-209-{HEAD}-after-{parent.RUN}-ticket.json'
    _, old_ticket = load_doc(api, release, old_ticket_name, previous['ticket_asset_id'], previous['ticket_sha'], began)
    nonce = old_ticket['registration_nonce']
    _, old_ack = load_doc(api, release, f'bare-personal-209-ack-{nonce}.json', previous['collector_ack_asset_id'],
                          previous['collector_ack_sha'], began)
    require(old_ticket['collector_ack_sha'] == previous['collector_ack_sha']
            and old_ticket['head'] == old_ack['head'] == HEAD and old_ticket['resume'] == old_ack['resume'] == parent.SELECTOR
            and old_ticket['destinations'] == old_ack['destinations'] == ticket['destinations']
            and old_ticket['collector_registration_id'] == old_ack['collector_registration_id'] ==
            previous['collector_registration_id'] != ticket['collector_registration_id']
            and old_ack['registration_nonce'] == nonce != ticket['registration_nonce'],
            'Successor must keep the old private destinations with a new independent registration')
    owner_proof(ticket, ack)


def evidence(api, release, now, created, storage, instant, repo_id, owner_account):
    path = f'{api.BASE}/actions/runs/{RUN}'
    # Check the latest physical attempt as well as the fixed first-attempt jobs.
    old = api.metadata(path)
    require(all(old.get(k) == v for k, v in ORIGIN['run'].items())
            and old['head_commit']['id'] == HEAD and old['head_commit']['tree_id'] == ORIGIN['tree']
            and old['repository']['id'] == old['head_repository']['id'] == repo_id
            and owner_account(old['actor']) and instant(old['updated_at']) <= created,
            'The failed restore has been retried, has not closed, or belongs to another build')
    preserved_cold.check_jobs(api, old, ORIGIN['jobs'])
    expected = {a['id']: a for a in ORIGIN['artifacts']}

    def artifacts(request):
        page = api.metadata(path + '/artifacts?' + request.split('?', 1)[1])
        for row in page['artifacts']:
            known = expected.get(row['id'])
            workflow = row['workflow_run']
            require(known and all(row.get(k) == v for k,v in known.items()) and workflow['id'] == RUN
                    and workflow['head_sha'] == HEAD and workflow['head_branch'] == old['head_branch']
                    and workflow['repository_id'] == workflow['head_repository_id'] == repo_id,
                    'Unexpected prior output; inspect the original restore before resuming')
        return page

    rows = storage.receipt_rows(artifacts)
    require(all(i in rows or now >= instant(a['expires_at']) for i,a in expected.items()),
            'Physical artifact disappeared before its retention deadline')
    # Both checkpoint and APK publication slots, including sealed cache fallback.
    prefixes = (f'r209-{RUN}-', f'bare-personal-209-{RUN}-', f'bare-personal-209-terminal-{RUN}-')
    require(not any(a['name'].startswith(prefixes) for a in release['assets']),
            'A private output from the failed restore needs reconciliation')
    for prefix in prefixes:
        q = urlencode(dict(ref='refs/heads/' + old['head_branch'], key=prefix, per_page=100))
        cache = api.metadata(api.BASE + '/actions/caches?' + q)
        require(type(cache['total_count']) is int and cache['total_count'] == 0 and cache['actions_caches'] == [],
                'A cache from the failed restore needs reconciliation')


def case(resume, head):
    import sys
    import failed_s2_restore
    if applies(resume, head):
        return sys.modules[__name__]
    if failed_s2_restore.applies(resume, head):
        return failed_s2_restore
    return None
