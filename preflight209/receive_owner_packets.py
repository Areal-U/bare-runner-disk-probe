"""Recover a complete sealed checkpoint on the registered owner's private machine.

Use authenticated GitHub captures in --inputs: run.json, publisher.json, release.json,
assets.json (all private release-asset pages), and {id}.bin for the physical claim,
its ticket and ACK, packet-outcome, packet sidecars and data. Include the claim,
ticket and ACK for every preceding registration in that Draft. An S5 successor
therefore needs the original S1 registration, its consumed continuation, and
the S5 producer’s registration. Pin the current claim ID/SHA from the owner’s
registration and the outcome ID/SHA from the original private Draft.
Supply the same accepted parent SHA and frontier identity used by this exact slot.
--age-identity stays with the owner. A verified tar is a private recovery copy;
the normal canonical manifest is still required to start a continuation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())

import owner
import owner_recovery
import recovery210 as pin
import retry210 as spent
import s5_recovery210 as s5
import s5_owner210
from receive_owner_draft import full_assets
from receive_owner_zip import check_run
import owner_apk as qc

BOT = ('github-actions[bot]', 41898282)


def load_json(path, cap):
    data = owner_recovery.bounded(path, cap)
    def unique(pairs):
        record = dict(pairs)
        qc.require(len(record) == len(pairs), 'Duplicate JSON fields in owner evidence')
        return record
    return json.loads(data, object_pairs_hook=unique)


def uploaded(rows, name, cap, folder, *, start, end, uploader, retry=False):
    row = qc.collector.private_row(rows, name, retry=retry)
    if retry:
        other = [r for r in rows if r['id'] != row['id'] and r['name'] in (name, name+'-retry1')]
        qc.require((row['name'] == name and not other) or
                   (len(other) == 1 and other[0]['name'] == name and other[0]['state'] == 'starter'
                    and other[0]['size'] == 0), 'Conflicting private stage or retry residue')
    aid = row['id']
    physical_url = f'https://api.github.com/repos/{owner.REPO}/releases/assets/{aid}'
    qc.require(row['url'] == physical_url and (row['uploader']['login'], row['uploader']['id']) == uploader and
               start <= owner.instant(row['created_at']) <= owner.instant(row['updated_at']) <= end and
               type(row['size']) is int and 0 < row['size'] <= cap, 'Foreign private asset, uploader or interval')
    path = folder / f'{aid}.bin'
    qc.require(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size == row['size'],
               'Missing or incomplete private asset bytes')
    return dict(id=aid, name=row['name'], bytes=row['size'], sha256=row['digest'][7:]), path


def document(row, cap):
    ref, path = row
    qc.require(qc.sha(path) == ref['sha256'], 'Private service and downloaded record digests differ')
    return load_json(path, cap)


def original(args, ctx, rows, run):
    # Bind the independently supplied physical claim and each of its two owner documents.
    genesis = qc.sha(Path(__file__).with_name('upstream-lock.json'))
    claims = [r for r in rows if r['id'] == args.claim]
    qc.require(len(claims) == 1 and claims[0]['digest'] == 'sha256:'+args.claim_sha, 'Other physical claim')
    name = claims[0]['name']
    start, end = owner.instant(run['created_at']), owner.instant(run['updated_at'])
    cr = uploaded(rows, name, 16384, args.inputs, start=start, end=end, uploader=BOT)
    claim = document(cr, 16384)
    head = ctx['producer_sha']
    generations = (pin, spent, s5)
    historical = next((p for p in generations if p.HEAD == head), None)
    resume = (None if historical is pin else pin.SELECTOR) if historical else s5.SELECTOR
    predecessors = generations[:generations.index(historical)] if historical else generations
    account = owner.OWNER['login'], owner.OWNER['id']
    before = owner.instant('1970-01-01T00:00:00Z')

    def read(name, aid, digest, latest):
        ref, path = uploaded(rows, name, 16384, args.inputs, start=before, end=latest, uploader=account)
        qc.require(type(aid) is int and (ref['id'], ref['sha256']) == (aid, digest),
                   'Receipt differs from immutable original claim')
        return document((ref, path), 16384)

    references = ('ticket_asset_id', 'ticket_sha', 'collector_ack_asset_id', 'collector_ack_sha', 'registration_nonce')
    qc.require(all(k in claim for k in references), 'Claim does not bind this physical run, head and owner')
    fixed = owner.holder_fields(ctx['producer_sha'], genesis, ctx['run'], *(claim[k] for k in references))
    if resume:
        parent = s5 if historical is None else pin
        qc.require(genesis == parent.GENESIS and ctx['ordinal'] > parent.ORDINAL and
                   all(ctx['run'] != p.RUN and args.claim != p.CLAIM for p in predecessors),
                   'The new packet source reuses a consumed registration or precedes its checkpoint')
        fixed.update(owner.claim_lineage(resume, head))
    qc.require(name == owner.claim_name(resume, head=head) and cr[0]['id'] == args.claim and
               cr[1].read_bytes() == owner.encode(fixed), 'Claim does not bind this physical run, head and owner')
    ticket = read(owner.ticket_name(ctx['producer_sha'], resume), claim['ticket_asset_id'], claim['ticket_sha'], start)
    ack = read(f'{owner.CAMPAIGN}-ack-{ticket["registration_nonce"]}.json', claim['collector_ack_asset_id'],
               claim['collector_ack_sha'], start)
    owner.validate_route(ticket, ack, head=ctx['producer_sha'], genesis=genesis, created=start, now=start, resume=resume)
    qc.require(ticket['collector_ack_asset_id'] in ('lookup', claim['collector_ack_asset_id']) and
               ticket['collector_ack_sha'] == claim['collector_ack_sha'] and
               ticket['registration_nonce'] == claim['registration_nonce'], 'Different owner registration or ACK')
    qc.require(qc.hash_string(args.parent_identity, 64) and
               ((ctx['ordinal'] == 1 and args.parent == args.parent_identity == genesis) or
                (ctx['ordinal'] > 1 and genesis not in (args.parent, args.parent_identity))),
               'The supplied physical checkpoint parent differs from the selected slot')
    if historical:
        qc.require((head, ctx['run'], args.claim, cr[0]['bytes'], args.claim_sha,
                    claim['ticket_asset_id'], claim['ticket_sha'], claim['collector_ack_asset_id'], claim['collector_ack_sha']) ==
                   (historical.HEAD, historical.RUN, historical.CLAIM, historical.CLAIM_BYTES, historical.CLAIM_SHA,
                    historical.TICKET, historical.TICKET_SHA, historical.ACK, historical.ACK_SHA),
                   'Different physical registration for the historical packet source')
    if not resume:
        return
    qc.require(ctx['ordinal'] != parent.ORDINAL+1 or (args.parent, args.parent_identity) == (parent.SHA, parent.IDENTITY),
               'Wrong original archive or frontier for the first successor slot')

    for previous in predecessors:
        previous_resume = None if previous is pin else pin.SELECTOR
        prior_name = owner.claim_name(previous_resume, head=previous.HEAD)
        ref, path = uploaded(rows, prior_name, 16384, args.inputs, start=before, end=start, uploader=BOT)
        qc.require((ref['id'], ref['bytes'], ref['sha256']) == (previous.CLAIM, previous.CLAIM_BYTES, previous.CLAIM_SHA),
                   'Different physical predecessor claim')
        created = owner.instant(next(row['created_at'] for row in rows if row['id'] == previous.CLAIM))
        prior_ticket = read(owner.ticket_name(previous.HEAD, previous_resume), previous.TICKET, previous.TICKET_SHA, created)
        nonce = prior_ticket['registration_nonce']
        prior_ack = read(f'{owner.CAMPAIGN}-ack-{nonce}.json', previous.ACK, previous.ACK_SHA, created)
        owner.validate_route(prior_ticket, prior_ack, head=previous.HEAD, genesis=pin.GENESIS,
                             created=created, now=created, resume=previous_resume)
        if previous is s5:
            holder = s5_owner210.producer_holder(prior_ticket, prior_ack)
        elif previous is spent:
            holder = spent.consumed_holder(prior_ticket, prior_ack)
        else:
            holder = owner.holder_fields(pin.HEAD, pin.GENESIS, pin.RUN, pin.TICKET, pin.TICKET_SHA,
                                         pin.ACK, pin.ACK_SHA, nonce)
        raw = owner.encode(holder)
        qc.require(prior_ticket['collector_ack_asset_id'] in ('lookup', previous.ACK) and
                   prior_ticket['collector_ack_sha'] == previous.ACK_SHA and
                   claim['ticket_asset_id'] != previous.TICKET and claim['collector_ack_asset_id'] != previous.ACK and
                   claim['registration_nonce'] != nonce and path.read_bytes() == raw and owner.sha(raw) == previous.CLAIM_SHA,
                   'Predecessor registration or claim bytes differ')


def take(args):
    import checkpoint_packets as packets
    ctx = qc.origin(args)
    qc.require(not os.environ.get('GITHUB_ACTIONS') and os.environ.get('BARE_GENERATION') == '2.0.10',
               'Owner checkpoint decryption requires the independent 2.0.10 collection environment')
    rid, slot, head = ctx['run'], ctx['ordinal'], ctx['producer_sha']
    d = args.inputs
    run = load_json(d/'run.json', 256*1024)
    check_run(run, ctx)
    job = load_json(d/'publisher.json', 512*1024)
    qc.require(job['name'].split(' / ')[-1] == f'Receive private checkpoint slot {slot}' and
               job['status'] == 'completed' and job['conclusion'] in ('failure', 'cancelled', 'timed_out') and
               job['run_id'] == rid and job['run_attempt'] == 1 and job['head_sha'] == head and
               job['head_branch'] == owner.BRANCH and type(job['id']) is int and job['id'] > 0,
               'The original packet publisher has not closed with a recoverable failure')
    release = load_json(d/'release.json', 8*1024**2)
    qc.require(release['id'] == owner.RELEASE_ID and release['draft'] is True and owner.owner_account(release['author'])
               and release['url'] == f'https://api.github.com/repos/{owner.REPO}/releases/{owner.RELEASE_ID}',
               'Different owner or original private Draft')
    rows = full_assets(load_json(d/'assets.json', 16*1024**2), release)
    original(args, ctx, rows, run)
    stem = f'r210-{rid}-a1-s{slot:02}-'
    canonical = stem + 'manifest.json'
    qc.require(not any(r['name'] in (canonical, canonical+'-retry1') and r['state'] == 'uploaded' for r in rows),
               'A canonical publication already exists; reconcile that immutable manifest')
    def stage(name, limit):
        return uploaded(rows, stem+name, limit, d, start=owner.instant(job['started_at']),
                        end=owner.instant(job['completed_at']), uploader=BOT, retry=True)
    root = stage('packet-outcome.json', 65536)
    qc.require((root[0]['id'], root[0]['sha256']) == (args.outcome_id, args.outcome_sha), 'Other private outcome')
    outcome = document(root, 65536)
    qc.require(root[1].read_bytes() == json.dumps(outcome, sort_keys=True).encode('ascii'),
               'Outcome bytes differ from the original packet source form')
    total = outcome['sealed_bytes']
    expected_context = dict(schema='bare-personal-210-checkpoint-v1', key=f'bare-personal-210-{rid}-1-checkpoint-s{slot}',
                            run=rid, attempt=1, ordinal=slot, producer_sha=head, parent_sha=args.parent,
                            parent_identity=args.parent_identity, status='candidate')
    qc.require(all(type(outcome.get(k)) is type(v) and outcome[k] == v for k,v in expected_context.items()) and
               type(total) is int and 0 < total <= owner_recovery.b.CAP + 16*1024**2 and
               qc.hash_string(outcome['sealed_sha'],64) and owner_recovery.RECIPIENT == owner.RECIPIENT,
               'Wrong checkpoint or owner on the private packet stage')
    owner_recovery.checked(outcome['owner_recovery'], outcome, owner.RECIPIENT, args.claim, outcome['recipient_fpr'])
    count = (total + packets.PACKET_BYTES-1) // packets.PACKET_BYTES
    expected = {'packet-outcome.json'} | {f'packet-{i:03}{ext}' for i in range(count) for ext in ('','.json')}
    names = {r['name'][len(stem):].removesuffix('-retry1') for r in rows if r['name'].startswith(stem+'packet-')}
    qc.require(names == expected, 'Private packet stage has missing or unexpected members')
    key_context = {k:outcome[k] for k in owner_recovery.FIELDS}
    used_caches = set()
    private_parent = args.out.parent.stat()
    qc.require(stat.S_ISDIR(private_parent.st_mode) and private_parent.st_uid == os.getuid() and
               not private_parent.st_mode & 0o077, 'Output requires an owner-private directory')
    with tempfile.TemporaryDirectory(prefix='.r209-owner-', dir=args.out.parent) as scratch:
        work = Path(scratch)
        cipher = work/'checkpoint.cms'
        with cipher.open('xb') as sealed:
            for i in range(count):
                name = f'packet-{i:03}'
                ref, packet = stage(name, packets.PACKET_BYTES)
                sidecar_row = stage(name+'.json', 96*1024)
                sidecar = document(sidecar_row, 96*1024)
                qc.require(sidecar_row[1].read_bytes() == packets.data(sidecar), 'Noncanonical private receipt')
                piece, cache = sidecar['piece'], sidecar['cache']
                offset = i * packets.PACKET_BYTES
                size = min(total-offset, packets.PACKET_BYTES)
                qc.require(sidecar['schema'] == 'bare-personal-210-private-packet-v1' and
                           sidecar['release'] == owner.RELEASE_ID and sidecar['stage'] == ref and
                           set(sidecar) == {'schema','release','piece','cache','stage'} and
                           set(piece) == {'schema','claim','index','count','offset','bytes','sha256','outcome','meter_barrier'} and
                           all(type(piece[k]) is int for k in ('claim','index','count','offset','bytes')) and
                           piece['schema'] == 'r210-checkpoint-piece-v1' and piece['outcome'] == outcome and
                           (piece['index'], piece['claim'], piece['count'], piece['offset'], piece['bytes'], piece['sha256']) ==
                           (i, args.claim, count, offset, size, ref['sha256']) and ref['bytes'] == size and
                           type(piece['meter_barrier']) is bool and type(cache['id']) is int and cache['id'] > 0 and
                           cache['id'] not in used_caches and cache['ref'] == 'refs/heads/'+owner.BRANCH and
                           packets.service_row(cache) == cache and cache['version'] == packets.version('packet') and
                           cache['key'] == packets.generation_key(key_context,args.claim,i) and
                           cache['size_in_bytes'] <= packets.archive_bound(packets.PACKET_BYTES) and sealed.tell() == offset,
                           'Foreign, overlapping or inconsistent private packet receipt')
                used_caches.add(cache['id'])
                hasher = hashlib.sha256()
                with packet.open('rb') as source:
                    for block in iter(lambda: source.read(4*1024**2), b''):
                        hasher.update(block)
                        sealed.write(block)
                qc.require(hasher.hexdigest() == ref['sha256'], 'Private packet bytes differ from the physical asset')
        digest = owner_recovery.decrypt_checkpoint(work, outcome, args.age_identity, cipher, args.out,
                    run=rid, ordinal=slot, head=head, parent_sha=args.parent, claim_id=args.claim)
    return dict(status='private-owner-copy', run=rid, ordinal=slot, claim=args.claim, packet_outcome=args.outcome_id,
                publisher_job=job['id'], packets=count, bytes=outcome['bytes'], sha256=digest, canonical_manifest=False)


if __name__ == '__main__':
    os.umask(0o077)
    os.environ['BARE_GENERATION'] = '2.0.10'
    p = argparse.ArgumentParser(description=__doc__)
    for field in ('inputs','age-identity','out'):
        p.add_argument('--'+field, type=Path, required=True)
    for field in ('claim','run','slot','outcome-id'):
        p.add_argument('--'+field, type=int, required=True)
    for field in ('head','parent','parent-identity','claim-sha','outcome-sha'):
        p.add_argument('--'+field, required=True)
    print(json.dumps(take(p.parse_args()), sort_keys=True))
