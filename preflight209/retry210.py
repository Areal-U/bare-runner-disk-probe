"""Allow one replacement of the S1 consumer that stopped before its S2 upload."""
from datetime import datetime, timezone
from urllib.parse import urlencode

from checkpoint209 import encode, require

RUN = 46874537971
HEAD = '40f9aa19d340e04474f598d8e3baabebb6c3fb0b'
CLAIM = 822008890
CLAIM_BYTES = 1102
CLAIM_SHA = 'e1b0124e4ae4b77551f727a5c2a4e06bd567eb8d224eb5b009cd1ca2e706a09f'
TICKET = 821997004
TICKET_SHA = '963bf64e542e84f901c840debf7527ffa6c53ab866bb4ead80d11240b785765b'
ACK = 821992050
ACK_SHA = 'e89bec5ea55f0b9cafe19904370eb126e1d930bc651b6401f9566da2532c0a0a'
PROOF = dict(run=RUN, attempt=1, claim_asset_id=CLAIM, claim_sha256=CLAIM_SHA)
JOBS = {
    143437160966: ('Verify original private checkpoint receipt', 'success'),
    143437342239: ('Verify new generation and bind owner registration', 'success'),
    143437698985: ('slot01 / Check owner lease, retention and free storage before interval', 'success'),
    143437904067: ('slot01 / Compile APK slot 2', 'success'),
    143437904288: ('slot01 / Receive private checkpoint slot 2', 'success'),
    143569503045: ('slot01 / Certify exact private result', 'failure'),
    143569640662: ('Check terminal certificate', 'failure'),
}
CONTROLS = {
    15600201143: ('key', 2285, '9dc78882646d54300df50e571d5ab7cc4cfd6c2a77bbfddf09fec1a06f7a64ba', '2026-12-03T11:50:53Z'),
    15598859294: ('descriptor', 14385, '4accea78e572737a343fc8111da091d5d13a7696e540cbadab40241633a707ef', '2026-12-03T11:51:35Z'),
}


def check_scope(resume, head, *records):
    import recovery210 as s1
    if resume and head != HEAD:
        require(head != s1.HEAD and all(encode(r.get('replaces')) == encode(PROOF) for r in records),
                'The new registration must identify the exact consumed S1 claim')
    else:
        require(all('replaces' not in r for r in records), 'Unexpected replacement on a historical or cold receipt')


def claim_source(head):
    import recovery210 as s1
    return s1.RUN if head == HEAD else RUN


def consumed_holder(ticket, ack):
    import owner
    import recovery210 as s1
    nonce = ticket['registration_nonce']
    require(nonce == ack['registration_nonce'] and ticket['collector_ack_asset_id'] in ('lookup', ACK) and
            ticket['collector_ack_sha'] == ACK_SHA, 'Consumed registration refers to another ACK or nonce')
    claim = owner.holder_fields(HEAD, s1.GENESIS, RUN, TICKET, TICKET_SHA, ACK, ACK_SHA, nonce)
    claim.update(resume=s1.SELECTOR, **s1.PARENT_CLAIM_FIELDS)
    raw = owner.encode(claim)
    require(len(raw) == CLAIM_BYTES and owner.sha(raw) == CLAIM_SHA, 'Consumed S1 claim bytes differ')
    return claim


def consumed_owner(api, release, run):
    import owner
    import recovery210 as s1
    created, ended = owner.instant(run['created_at']), owner.instant(run['updated_at'])
    _, ticket = owner.doc(api, release, owner.ticket_name(HEAD, s1.SELECTOR), TICKET, TICKET_SHA, created)
    _, ack = owner.doc(api, release, owner.CAMPAIGN+'-ack-'+ticket['registration_nonce']+'.json', ACK, ACK_SHA, created)
    owner.validate_route(ticket, ack, head=HEAD, genesis=s1.GENESIS, created=created, now=ended, resume=s1.SELECTOR)
    name = owner.claim_name(s1.SELECTOR, head=HEAD)
    _, actual = owner.doc(api, release, name, CLAIM, CLAIM_SHA, ended, producer_claim=True)
    require(owner.encode(actual) == owner.encode(consumed_holder(ticket, ack)), 'Physical S1-consumer claim differs')
    return ticket, ack


def check_replacement(api, release, *, now=None):
    """Prove both attempts are closed and the spent consumer has no recoverable output."""
    import owner
    import recovery210 as s1
    now = now or datetime.now(timezone.utc)
    run = s1.physical_origin(api, RUN, HEAD)
    root = f'{api.BASE}/actions/runs/{RUN}'
    page = api.metadata(root+'/attempts/1/jobs?per_page=100')
    jobs = page['jobs']
    require(page['total_count'] == len(jobs) == len({j['id'] for j in jobs}) <= 100 and
            all(j['run_id'] == RUN and j['run_attempt'] == 1 and j['head_sha'] == HEAD and j['status'] == 'completed'
                for j in jobs) and
            {j['id']:(j['name'],j['conclusion']) for j in jobs if j['conclusion'] != 'skipped'} == JOBS,
            'S2 compute, independent receiver or failed certification differs')
    receiver, = [j for j in jobs if j['id'] == 143437904288]
    require({s['name']:s['conclusion'] for s in receiver['steps'] if s['number'] in (12,13,14)} == {
        'Discover exact peer outcome':'success', 'Fetch authenticated outcome by immutable artifact ID':'skipped',
        'Receive bounded ciphertext and independently verify fixed private publication':'skipped'},
        'Original S2 received or attempted publication of an outcome')
    inventory = api.metadata(root+'/artifacts?per_page=100')
    rows = inventory['artifacts']
    ids = {r['id'] for r in rows}
    require(inventory['total_count'] == len(rows) == len(ids) and ids <= CONTROLS.keys(),
            'Unresolved S2 Artifact or incomplete inventory')
    for row in rows:
        suffix, size, digest, expires = CONTROLS[row['id']]
        require((row['name'], row['size_in_bytes'], row['digest'], owner.instant(row['expires_at'])) ==
                (f'r210-{RUN}-a1-s02-{suffix}', size, 'sha256:'+digest, owner.instant(expires)),
                'Different S2 control Artifact')
    require(all(aid in ids or now >= owner.instant(values[3]) for aid, values in CONTROLS.items()),
            'A control Artifact disappeared before expiry')
    prefixes = (f'r210-{RUN}-', f'bare-personal-210-{RUN}-', f'bare-personal-210-terminal-{RUN}-',
                f'bare-personal-210-owner-{RUN}-')
    require(not any(row['name'].startswith(prefixes) for row in release['assets']),
            'Private S2 checkpoint, partial transfer or APK requires recovery first')
    for prefix in prefixes:
        args = urlencode(dict(ref='refs/heads/'+owner.BRANCH, key=prefix, per_page=100))
        caches = api.metadata(f'{api.BASE}/actions/caches?{args}')
        require(caches['total_count'] == 0 and caches['actions_caches'] == [],
                'Sealed S2 cache or partial transfer requires recovery first')
    consumed_ticket, _ = consumed_owner(api, release, run)
    return run, consumed_ticket
