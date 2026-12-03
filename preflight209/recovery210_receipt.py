"""Reconfirm the three immutable 2.0.10 S5 assets on a separate read-only job."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import time

import campaign
from checkpoint209 import encode, require
import s5_recovery210 as pin
import recovery210 as cold
import retry210
from private_receipt import epoch, read_only
from visibility_retry210 import check_asset_url, probe as probe_routes
import normal

FRESH = 600
MAX_WAIT = 70 * 60


def expected():
    return pin.expected()


def assets():
    return ((pin.MANIFEST, pin.STEM+'manifest.json', pin.MANIFEST_BYTES, pin.MANIFEST_SHA), *pin.PARTS)


def verify_archive(api):
    # Feed the exact ordered bytes into a second SHA while the pinned helper
    # checks the immutable ID, size and digest of each part in the same pass.
    digest = hashlib.sha256()
    class Sink:
        def write(self, block):
            digest.update(block)
    sink = Sink()
    for aid, _, size, part_sha in pin.PARTS:
        api.download(aid, size, part_sha, sink)
    require(sum(p[2] for p in pin.PARTS) == pin.SIZE and digest.hexdigest() == pin.SHA,
            'Reassembled S5 checkpoint hash or size differs')


def execution(env, job):
    event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    mode = campaign.dispatch(env, event)
    run = env['GITHUB_RUN_ID']
    require(mode in ('build-apk', 'verify-checkpoint') and env['GITHUB_JOB'] == job and
            re.fullmatch('[1-9][0-9]{0,18}', run) and int(run) not in pin.ORIGINS and
            encode(json.loads(event['inputs']['resume'])) == encode(pin.SELECTOR),
            'Wrong S5 receipt workflow, job or recovery parent')
    return dict(schema='bare-personal-210-s5-private-readback-v1', run=int(run), attempt=1, head=env['GITHUB_SHA'],
                ref=env['GITHUB_REF'], mode=mode, workflow=campaign.WORKFLOW, origin=pin.SELECTOR)


def verifier(api, ctx, status):
    path = f"{api.BASE}/actions/runs/{ctx['run']}/attempts/1/jobs?per_page=100"
    for pause in (0, 2, 4, 8, 16, 30):
        if pause:
            time.sleep(pause)
        page = api.metadata(path)
        jobs = page['jobs']
        require(type(page['total_count']) is int and len(jobs) <= page['total_count'] <= 100 and
                len({j['id'] for j in jobs}) == len(jobs), 'Ambiguous verifier inventory')
        matches = [j for j in jobs if j['name'] == pin.JOB]
        require(len(matches) <= 1, 'Duplicated physical S5 verifier')
        if len(jobs) != page['total_count'] or not matches:
            continue
        job = matches[0]
        require(type(job['id']) is int and job['id'] > 0 and job['head_sha'] == ctx['head'] and
                job['run_id'] == ctx['run'] and job['run_attempt'] == 1, 'Foreign physical S5 verifier')
        steps = [s for s in job.get('steps', []) if s['name'] == pin.STEP]
        require(len(steps) <= 1, 'Duplicated physical receipt step')
        if job['status'] == status and steps:
            conclusion = 'success' if status == 'completed' else None
            if job['conclusion'] == conclusion and (steps[0]['status'], steps[0]['conclusion']) == (status, conclusion):
                return job, steps[0]
        require(job['status'] != 'completed' or job['conclusion'] == 'success', 'Physical S5 verifier failed')
    raise ValueError('Unconfirmed physical S5 verification job and step')


def snapshot(api):
    release = normal.list_private(api)
    require(release['id'] == normal.b.RELEASE and release['draft'] is True and release['published_at'] is None and
            release['author']['id'] == 292261483, 'Wrong or published owner Draft')
    rows = [api.asset_info(release, name, size, sha, aid) for aid, name, size, sha in assets()]
    names = {row['name'] for row in rows}
    require(len(names) == len(assets()) and len(release['assets']) == len({r['id'] for r in release['assets']}) ==
            len({r['name'] for r in release['assets']}), 'Ambiguous Draft inventory')
    for row in rows:
        check_asset_url(release, row)
    # The anchored provider returns the complete list. Bind the origin's records
    # and release identity without making unrelated release writes part of S5.
    scope = f'r210-{pin.RUN}-a1-s'
    spent_scope = f'r210-{retry210.RUN}-'
    fields = ('id', 'name', 'state', 'size', 'digest', 'created_at', 'updated_at', 'browser_download_url')
    pin.check_draft(release)
    origin_ids = {p for source in (cold, retry210, pin) for p in (source.CLAIM, source.ACK, source.TICKET)}
    prefixes = (scope, spent_scope, f'r210-{cold.RUN}-')
    origin_rows = sorted((r for r in release['assets'] if r['name'].startswith(prefixes) or r['id'] in origin_ids),
                         key=lambda row: row['id'])
    release_fields = ('id', 'draft', 'published_at', 'created_at', 'target_commitish', 'name', 'tag_name', 'html_url', 'url')
    material = [[release[k] for k in release_fields], [[r[k] for k in fields] for r in origin_rows]]
    return hashlib.sha256(encode(material)).hexdigest(), rows, release


def manifest(api):
    raw = io.BytesIO()
    api.download(pin.MANIFEST, pin.MANIFEST_BYTES, pin.MANIFEST_SHA, raw)
    data = raw.getvalue()
    require(len(data) == pin.MANIFEST_BYTES and hashlib.sha256(data).hexdigest() == pin.MANIFEST_SHA and
            data == encode(expected()), 'Different S5 manifest bytes, version, parent, identity or parts')
    return json.loads(data)


def produce(api, *, env=os.environ):
    ctx = execution(env, 'checkpoint-privacy')
    pin.compatible_checkout(ctx['head'])
    with read_only(api):
        job, _ = verifier(api, ctx, 'in_progress')
        before, rows, release = snapshot(api)
        pin.verify_origin(api, release)
        manifest(api)
        verify_archive(api)
        deadline = min(epoch(job['started_at']) + 84*60, time.time() + MAX_WAIT)
        stamps = probe_routes(api, rows, pin.RETRY_AT, deadline)
        after, _, _ = snapshot(api)
        require(before == after, 'Original Draft changed during S5 readback')
    return dict(context=ctx, job=job['id'], snapshot=before, authenticated=assets(), nonredirecting_404=stamps)


def accept(api, serialized, *, env=os.environ):
    ctx = execution(env, 'admit')
    require(isinstance(serialized, str) and 0 < len(serialized) <= 8192, 'Missing needs-bound S5 receipt')
    receipt = json.loads(serialized)
    require(isinstance(receipt, dict) and serialized == encode(receipt).decode('ascii') and
            set(receipt) == {'context','job','snapshot','authenticated','nonredirecting_404'},
            'Malformed verifier result')
    with read_only(api):
        job, step = verifier(api, ctx, 'completed')
        require(encode(receipt['context']) == encode(ctx) and type(receipt['job']) is int and
                receipt['job'] == job['id'] and encode(receipt['authenticated']) == encode(assets()),
                'S5 proof belongs to a different verifier, run or checkpoint')
        now = time.time()
        observations = receipt['nonredirecting_404']
        keys = {f'{aid}/{route}' for aid, *_ in assets() for route in ('api','direct')}
        require(isinstance(observations, dict) and set(observations) == keys and
                all(type(t) is int and max(pin.RETRY_AT, epoch(job['started_at']), epoch(step['started_at'])) <= t <=
                    min(epoch(job['completed_at']), epoch(step['completed_at'])) and
                    0 <= now-t <= FRESH for t in observations.values()) and
                max(observations.values()) - min(observations.values()) <= 60,
                'Stale, incomplete or impossible S5 privacy observations')
        current, _, _ = snapshot(api)
        require(receipt['snapshot'] == current, 'S5 evidence changed between physical jobs')
        return manifest(api)


if __name__ == '__main__':
    api = normal.b.auth_api()
    if sys.argv[1:] in ([], ['produce']):
        normal.b.output(receipt=encode(produce(api)).decode('ascii'))
    elif sys.argv[1:] == ['accept']:
        doc = accept(api, os.environ['R210_RECOVERY_RECEIPT'])
        print('S5 private receipt verified', doc['key'])
    else:
        raise SystemExit('Expected produce or accept')
