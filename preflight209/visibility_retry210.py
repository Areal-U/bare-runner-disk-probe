"""Finish a rate-limited checkpoint readback in the same physical production run."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import time

from checkpoint209 import encode, require
from private_receipt import PrivacyChecks, epoch, read_only
import normal
import owner


CHECK_STEP = 'Read back the rate-limited checkpoint'
WORK_STEP = 'Compile on the reviewed normal entry and freeze its actual frontier'
PUBLISH_STEP = 'Receive bounded ciphertext and independently verify fixed private publication'
MAX_MINUTES = 85
FRESH_SECONDS = 600


def pending_reset(observations):
    """A lack of time or an ambiguous failure is not a provider reset."""
    rows = list(observations.values())
    if not rows or not all(r.get('authenticated') == 'verified' and r.get('direct') == '404' for r in rows):
        return None
    limited = [i for i, r in enumerate(rows) if r.get('api') == 'rate_limited']
    if len(limited) != 1:
        return None
    index = limited[0]
    if not (all(r.get('api') == '404' for r in rows[:index])
            and all(r.get('api') == 'not_probed' for r in rows[index+1:])):
        return None
    reset = rows[index].get('retry_at')
    return reset if type(reset) is int and reset > 0 else None


def probe(api, rows, retry_at, deadline):
    now = time.time()
    require(type(retry_at) is int and retry_at > 0 and
            max(now, retry_at) + normal.VISIBILITY_REQUEST_SECONDS <= deadline,
            'Provider reset exceeds the available verification window')
    if now < retry_at:
        time.sleep(retry_at - now)
    require(time.time() >= retry_at, 'Provider reset time has not arrived')
    checks = PrivacyChecks(api, rows, deadline)
    keys = {f"{r['id']}/{route}" for r in rows for route in ('direct', 'api')}
    require(len(keys) == 2 * len(rows) and rows, 'Empty or duplicate checkpoint assets')
    for _ in range(2):
        good, _ = normal.visibility(checks, rows, deadline)
        require(good and set(checks.stamps) == keys, 'Incomplete anonymous checkpoint verification')
        now = time.time()
        if now <= deadline and all(retry_at <= t <= now and now-t <= 60 for t in checks.stamps.values()):
            return checks.stamps
    raise ValueError('Anonymous observations did not fit one fresh 60-second window')


class PendingJob(ValueError):
    """The Actions jobs index has not caught up with this workflow step."""


def source_jobs(api, ctx, claim, *, completed=False):
    require(type(claim) is int and claim > 0, 'Missing bound owner claim')
    path = f"{api.BASE}/actions/runs/{ctx['run']}/attempts/1/jobs?per_page=100"
    doc = api.metadata(path)
    jobs = doc['jobs']
    require(type(doc['total_count']) is int and 0 <= len(jobs) <= doc['total_count'] <= 100 and
            len({row['id'] for row in jobs}) == len(jobs), 'Incomplete or duplicate physical slot jobs')
    if len(jobs) < doc['total_count']:
        raise PendingJob('Incomplete physical job listing')
    ordinal = ctx['ordinal']
    required = [(f'Compile APK slot {ordinal}', WORK_STEP, True),
                (f'Receive private checkpoint slot {ordinal}', PUBLISH_STEP, True),
                (f'Recheck private checkpoint slot {ordinal}', CHECK_STEP, completed)]
    result = []
    for label, step, done in required:
        matches = [row for row in jobs if row['name'].endswith(' / ' + label)]
        require(len(matches) <= 1, 'Ambiguous physical checkpoint job: ' + label)
        if not matches:
            raise PendingJob('Physical job has not appeared: ' + label)
        row = matches[0]
        require(type(row['id']) is int and row['id'] > 0 and row['head_sha'] == ctx['producer_sha'] and
                row['run_id'] == ctx['run'] and row['run_attempt'] == ctx['attempt'] == 1 and
                row['head_branch'] == owner.BRANCH, 'Physical checkpoint job belongs to a different run')
        expected = ('completed', 'success') if done else ('in_progress', None)
        state = (row['status'], row['conclusion'])
        if state != expected and state[0] in ('queued', 'waiting', 'in_progress') and state[1] is None:
            raise PendingJob('Physical checkpoint job state still pending')
        require(state == expected, 'Checkpoint job did not succeed')
        steps = [s for s in row.get('steps', []) if s['name'] == step]
        require(len(steps) <= 1, 'Duplicate physical checkpoint step')
        if not steps or (steps[0]['status'] in ('queued', 'pending', 'in_progress') and steps[0]['conclusion'] is None
                         and steps[0]['status'] != expected[0]):
            raise PendingJob('Physical checkpoint step state still pending')
        require((steps[0]['status'], steps[0]['conclusion']) == expected, 'Unconfirmed physical checkpoint step')
        result.append(row)
    wrappers = {r['name'].rsplit(' / ', 1)[0] for r in result}
    require(len(wrappers) == 1 and re.fullmatch(r'slot(?:0[1-9]|1[0-2])', wrappers.pop()),
            'Different physical reusable slot invocations')
    return result


def subject(env):
    ctx = normal.context()
    candidate = json.loads(env['R210_PENDING'])
    claim = normal.b.env_int('R28_COLLECTION_CLAIM')
    require(encode(candidate['context']) == encode(ctx) and type(candidate['claim']) is int and
            candidate['claim'] == claim and type(candidate['retry_at']) is int and candidate['retry_at'] > 0 and
            type(candidate['manifest']) is int and candidate['manifest'] > 0 and
            all(normal.sha_check(candidate[k]) for k in ('manifest_sha', 'archive_sha', 'identity')) and
            candidate['manifest'] == normal.b.env_int('R210_MANIFEST') and
            (candidate['manifest_sha'], candidate['archive_sha'], candidate['identity']) ==
            (env['R210_MANIFEST_SHA'], env['R210_ARCHIVE_SHA'], env['R210_IDENTITY']) and
            type(candidate['headroom']) is bool and env['R210_HEADROOM'] == str(candidate['headroom']).lower(),
            'Rate-limit receipt differs from the current physical publisher, worker, claim or parent')
    assets = candidate['assets']
    require(isinstance(assets, list) and 2 <= len(assets) <= 3 and
            all(isinstance(a, list) and len(a) == 3 and type(a[0]) is int and a[0] > 0 and
                type(a[1]) is int and a[1] > 0 and normal.sha_check(a[2]) for a in assets) and
            len({a[0] for a in assets}) == len(assets) and
            (assets[0][0], assets[0][2]) == (candidate['manifest'], candidate['manifest_sha']),
            'Original publisher did not bind the complete immutable asset set')
    return ctx, candidate


def check_asset_url(release, row):
    tag = release['html_url'].rsplit('/', 1)[-1]
    require(row['browser_download_url'] == f"https://github.com/{owner.REPO}/releases/download/{tag}/{row['name']}",
            'Anonymous direct URL does not identify this registered Draft and checkpoint asset')


def snapshot(api, ctx, candidate, manifest):
    release = normal.list_private(api)
    require(release['id'] == owner.RELEASE_ID and release['draft'] is True and release['published_at'] is None
            and owner.owner_account(release['author']), 'Wrong private owner Draft')
    stem = normal.private_stem(ctx['ordinal'])
    by_id = {a['id']:a for a in release['assets']}
    manifest_row = by_id[candidate['manifest']]
    expected = [(candidate['manifest'], 'manifest.json', manifest_row['size'], candidate['manifest_sha'])]
    expected.extend((p['id'], f'p{i:02}', p['bytes'], p['sha256']) for i,p in enumerate(manifest['parts']))
    require([[aid, size, digest] for aid, _, size, digest in expected] == candidate['assets'],
            'Publisher asset set differs from the immutable manifest')
    rows = []
    for aid, suffix, size, digest in expected:
        name = stem + '-' + suffix
        matching = [a for a in release['assets'] if a['name'] in (name, name+'-retry1') and a['state'] == 'uploaded']
        require(len(matching) == 1 and matching[0]['id'] == aid, 'Missing or ambiguous committed checkpoint asset')
        row = api.asset_info(release, matching[0]['name'], size, digest, aid)
        require(row['uploader']['id'] == 41898282 and row['uploader']['login'] == 'github-actions[bot]',
                'Unexpected private checkpoint uploader')
        check_asset_url(release, row)
        rows.append(row)
    claim = by_id[candidate['claim']]
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    resume = owner.resume_input(event)
    name = owner.claim_name(resume, head=ctx['producer_sha'])
    require(claim['name'] == name and sum(a['name'] == name for a in release['assets']) == 1 and
            claim['state'] == 'uploaded' and 0 < claim['size'] <= 16384 and
            (claim['uploader']['id'],claim['uploader']['login']) == (41898282,'github-actions[bot]'),
            'Wrong current immutable claim')
    digest = claim['digest'].removeprefix('sha256:')
    require(normal.sha_check(digest), 'Missing owner claim digest')
    content = io.BytesIO()
    api.download(claim['id'], claim['size'], digest, content)
    body = json.loads(content.getvalue())
    owner.check_scope(resume, ctx['producer_sha'], body)
    lineage = owner.claim_lineage(resume, ctx['producer_sha'])
    require(body['origin_run'] == ctx['run'] and body['producer_attempt'] == 1 and body['head'] == ctx['producer_sha']
            and body['genesis'] == os.environ['R209_GENESIS'] and body['repository_id'] == owner.REPO_ID and
            body['campaign'] == owner.CAMPAIGN and body['destination_commitment'] == owner.DESTINATION_HASH and
            body['branch'] == owner.BRANCH and body['workflow'] == owner.WORKFLOW and
            body['release_id'] == owner.RELEASE_ID and body['recipient'] == owner.RECIPIENT and body.get('resume') == resume and
            all(encode(body.get(k)) == encode(v) for k, v in lineage.items()),
            'Immutable owner claim belongs to a different physical run or reservation')
    fields = ('id','name','size','digest','state','created_at','updated_at','browser_download_url')
    draft = ('id','draft','published_at','created_at','target_commitish','name','tag_name','html_url','url')
    material = [[release[k] for k in draft], [[a[k] for k in fields] for a in [claim,*rows]]]
    return hashlib.sha256(encode(material)).hexdigest(), rows


def load_manifest(ctx, candidate):
    m = normal.get_manifest(candidate['manifest'], candidate['manifest_sha'], ctx['ordinal'])
    require(normal.same(m) and (m['sha256'],m['identity']) == (candidate['archive_sha'],candidate['identity']) and
            m['format'] == 'tar.zst' and m['next_has_headroom'] is candidate['headroom'],
            'Committed checkpoint differs from the prior observed publisher result')
    return m


def full_read(api, manifest):
    total = hashlib.sha256()
    class Sink:
        size = 0
        def write(self, data):
            self.size += len(data)
            total.update(data)
    sink = Sink()
    for part in manifest['parts']:
        api.download(part['id'], part['bytes'], part['sha256'], sink)
    require(sink.size == manifest['bytes'] and total.hexdigest() == manifest['sha256'],
            'Authenticated full private archive readback differs')


def owner_deadline(env):
    store_end = int(env['R28_STORAGE_UNTIL']) - owner.SEGMENT - owner.storage.JOURNAL_TAIL - owner.storage.JOURNAL_DAYS*owner.storage.DAY
    return min(int(env['R209_LATEST_START']), store_end)


def verify(api, env, *, receipt=None):
    completed = receipt is not None
    require(env['GITHUB_JOB'] == ('certify' if completed else 'visibility-retry'),
            'Only the physical verifier and certificate may handle the pending receipt')
    ctx, candidate = subject(env)
    with read_only(api):
        for delay in (0, 2, 4, 8, 16):
            if delay:
                time.sleep(delay)
            try:
                jobs = source_jobs(api, ctx, candidate['claim'], completed=completed)
                break
            except PendingJob:
                if delay == 16:
                    raise
        verifier = jobs[-1]
        event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
        resume = owner.resume_input(event)
        position = ctx['ordinal'] - (resume['ordinal'] if resume else 0)
        require(verifier['name'].split(' / ')[0] == f'slot{position:02}',
                'Wrong physical slot for this logical ordinal and dispatch origin')
        step = next(s for s in verifier['steps'] if s['name'] == CHECK_STEP)
        start = max(epoch(verifier['started_at']), epoch(step['started_at']))
        proof_end = min(owner_deadline(env), epoch(verifier['started_at']) + (MAX_MINUTES-1)*60)
        binding = dict(subject=candidate, jobs=[r['id'] for r in jobs])
        if completed:
            # The successful verifier, its exact step and needs output attest the two matching Draft snapshots.
            # This job has only contents:read and reads only the physical Actions job inventory.
            stamps = receipt['observations']
            now = time.time()
            finished = min(epoch(verifier['completed_at']), epoch(step['completed_at']), proof_end)
            require(encode(receipt['binding']) == encode(binding) and normal.sha_check(receipt['snapshot']) and
                    set(stamps) == {f'{aid}/{route}' for aid, _, _ in candidate['assets'] for route in ('direct','api')} and
                    all(type(t) is int and max(candidate['retry_at'], start) <= t <= finished and
                        0 <= now-t <= FRESH_SECONDS for t in stamps.values()) and
                    max(stamps.values())-min(stamps.values()) <= 60 and now <= owner_deadline(env),
                    'Unbound, stale or incomplete private visibility receipt')
            return
        require(start <= time.time() < proof_end, 'The physical job, owner or storage window has expired')
        m = load_manifest(ctx, candidate)
        before, rows = snapshot(api, ctx, candidate, m)
        full_read(api, m)
        stamps = probe(api, rows, candidate['retry_at'], proof_end)
        after, _ = snapshot(api, ctx, candidate, m)
        require(before == after and time.time() <= proof_end, 'Private generation changed or expired during verification')
        return dict(binding=binding, snapshot=before, observations=stamps)


if __name__ == '__main__':
    import sys
    if sys.argv[1:] == ['produce']:
        proof = verify(normal.b.auth_api(), os.environ)
        normal.b.output(receipt=encode(proof).decode('ascii'))
    elif sys.argv[1:] == ['accept']:
        verify(normal.b.auth_api(), os.environ, receipt=json.loads(os.environ['R210_VERIFIED_RECEIPT']))
        normal.b.output(verified='true')
    else:
        raise SystemExit('Expected produce or accept')
