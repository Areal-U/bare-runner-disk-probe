"""Independently check all original Draft assets before the continuation can compute.

The consumer receives the producer's JSON exclusively via the workflow's needs output,
never a dispatch input. Both steps check the physical workflow job and current Draft.
"""
import hashlib
import io
import json
import os
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preflight28' / 'bridge'))
import normal
from checkpoint209 import require

ORIGIN = 46321411129
HEAD = 'e387d30782c3eae6c4f694c05541ef697c9f348e'
MANIFEST = 810715359
PART = 810713794
MANIFEST_SHA = '0bfd26b76084fe562202b180d13f613bbff7ea669f4e45c771cadb967ba1743c'
PART_SHA = '0d379ba57c45399b848e0e2b87f450a7dbeb1729a8d8b699427eed65af8f290d'
PART_BYTES = 1258776866
SELECTOR = dict(origin_run=ORIGIN, ordinal=1, manifest_id=MANIFEST, manifest_sha=MANIFEST_SHA)
ORDINAL = 1
STEM = 'r209-46321411129-a1-s01-'
ASSETS = ((MANIFEST, STEM+'manifest.json', 818, MANIFEST_SHA), (PART, STEM+'p00', PART_BYTES, PART_SHA))
MANIFEST_SIZE = 818
PARTS = (dict(id=PART, name=STEM+'p00', bytes=PART_BYTES, sha256=PART_SHA),)
WORKFLOW = '.github/workflows/bare-checkpoint-transfer.yml'
JOB = 'Verify original private checkpoint receipt'
REFS = {'build-apk':'refs/heads/bare-coexist-v2.0.9', 'verify-checkpoint':'refs/heads/bare-209-s7-qc-recovery-20261201'}
MAX_WAIT = 70 * 60
FRESH = 10 * 60


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(encode(value).encode('ascii')).hexdigest()


def epoch(stamp):
    require(isinstance(stamp, str) and stamp.endswith('Z'), 'Missing GitHub UTC timestamp')
    return int(datetime.fromisoformat(stamp[:-1]+'+00:00').timestamp())


def execution(selector, job):
    env = os.environ
    event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    inputs = event['inputs']
    mode = inputs['mode']
    ref = env['GITHUB_REF']
    head = env['GITHUB_SHA']
    repo = normal.b.REPO
    require(mode in REFS and ref == REFS[mode] and env['GITHUB_JOB'] == job and
            env['GITHUB_WORKFLOW_REF'] == repo+'/'+WORKFLOW+'@'+ref and
            env['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and env['GITHUB_RUN_ATTEMPT'] == '1' and
            env['GITHUB_REPOSITORY'] == repo and event['repository']['id'] == 1450926240 and
            event['sender']['id'] == 292261483 and env['GITHUB_ACTOR'] == 'Areal-U' and
            re.fullmatch('[a-f0-9]{40}', head) and normal.R209 and
            encode(selector) == encode(SELECTOR) and encode(json.loads(inputs['resume'])) == encode(SELECTOR),
            'Wrong private receipt selector, actor, workflow or mode')
    return dict(schema=1, run=int(env['GITHUB_RUN_ID']), attempt=1, head=head, ref=ref,
                mode=mode, workflow=WORKFLOW, origin=SELECTOR, producer_head=HEAD)


def physical_job(api, context, status):
    # The verifier precedes admit and all compute slots. Refuse a partial job listing.
    path = f"{api.BASE}/actions/runs/{context['run']}/attempts/1/jobs?per_page=100"
    for pause in (0, 2, 4, 8):
        if pause:
            time.sleep(pause)
        page = api.metadata(path)
        jobs = page['jobs']
        unique = len({j['id'] for j in jobs}) == len(jobs)
        require(unique and 0 <= page['total_count'] <= 100, 'Ambiguous verifier job inventory')
        rows = [j for j in jobs if j['name'] == JOB]
        require(len(rows) <= 1, 'More than one physical private receipt verifier')
        if len(jobs) != page['total_count'] or not rows:
            continue
        row = rows[0]
        require(type(row['id']) is int and row['id'] > 0 and row['head_sha'] == context['head'] and
                row['run_id'] == context['run'] and row['run_attempt'] == 1,
                'Private receipt verifier has a different physical identity')
        if row['status'] == status and row['conclusion'] == ('success' if status == 'completed' else None):
            return row
        require(row['status'] in ('queued', 'waiting', 'in_progress') and row['conclusion'] is None,
                'Independent private receipt verifier did not succeed')
    raise ValueError('GitHub has not confirmed the required physical verifier job state')


@contextmanager
def read_only(api):
    request = api.request

    def get(host, method, path, **kwargs):
        require(method in ('GET', 'HEAD') and kwargs.get('body') is None and
                not any(k in kwargs for k in ('length', 'content_type')), 'Private verifier permits reads only')
        return request(host, method, path, **kwargs)

    api.request = get
    try:
        yield
    finally:
        api.request = request


def snapshot(api):
    release = normal.list_private(api)
    require(release['draft'] is True and release['published_at'] is None and release['id'] == 452114666,
            'Original owner Draft is no longer private')
    fields = ('id','draft','published_at','created_at','target_commitish','name','tag_name','html_url','url')
    generation = {key:release[key] for key in fields}
    generation['updated_at'] = release.get('updated_at')
    epoch(generation['created_at'])
    if generation['updated_at'] is not None:
        epoch(generation['updated_at'])
    # draft() verifies the registered alias and reads both historical claim sentinels.
    generation['owner_id'] = release['author']['id']
    require(generation['owner_id'] == 292261483, 'Unexpected release author')
    prefix = f'r209-{ORIGIN}-a1-s'
    later = re.compile(re.escape(prefix)+r'(\d{2})-manifest\.json(?:-retry1)?')
    require(not any(int(m[1]) > ORDINAL for row in release['assets'] if (m:=later.fullmatch(row['name']))),
            'Origin has a later private checkpoint')
    rows = [api.asset_info(release, name, size, digest, aid) for aid,name,size,digest in ASSETS]
    keys = ('id','name','size','digest','state','created_at','updated_at','browser_download_url')
    assets = [{k:row[k] for k in keys} for row in rows]
    for row in assets:
        require(epoch(row['created_at']) <= epoch(row['updated_at']), 'Invalid checkpoint asset clock')
    return fingerprint([generation, assets]), rows


def manifest(api):
    raw = io.BytesIO()
    api.download(MANIFEST, MANIFEST_SIZE, MANIFEST_SHA, raw)
    data = raw.getvalue()
    require(len(data) == MANIFEST_SIZE and hashlib.sha256(data).hexdigest() == MANIFEST_SHA,
            'Retained manifest bytes differ')
    doc = json.loads(data)
    require(doc['run'] == ORIGIN and doc['attempt'] == 1 and doc['ordinal'] == ORDINAL and doc['producer_sha'] == HEAD and
            doc['next_has_headroom'] is True and doc['sha256'] == PART_SHA and
            doc['bytes'] == PART_BYTES and doc['parts'] == list(PARTS),
            'Retained manifest does not describe the fixed checkpoint')
    return doc


def routes():
    return [f'{aid}/{route}' for aid,_,_,_ in ASSETS for route in ('direct','api')]


class PrivacyChecks:
    """Reuse the pinned HTTP classifier; retain only safe metadata, including a reset beyond our budget."""

    def __init__(self, api, rows, deadline):
        self.api = api
        self.API = api.API
        self.BASE = api.BASE
        self.ids = {urlsplit(r['browser_download_url']).path:r['id'] for r in rows}
        self.ids.update({f"{api.BASE}/releases/assets/{r['id']}":r['id'] for r in rows})
        self.deadline = deadline
        self.stamps = {}

    def anonymous_status(self, host, path, route):
        aid = self.ids[path]
        key = f'{aid}/{route}'
        # In a refresh pass keep recent checks; a newer API check cannot refresh an older direct check.
        if key in self.stamps and 0 <= time.time()-self.stamps[key] < 60:
            return None
        retry = self.api.anonymous_status(host, path, route)
        now = int(time.time())
        print('R209_PRIVACY_PROBE', encode(dict(id=aid, route=route, observed_at=now,
              status='404-no-redirect' if retry is None else 'rate-limited',
              retry_at=retry, deadline=self.deadline)), flush=True)
        if retry is None:
            self.stamps[key] = now
        else:
            self.stamps.pop(key, None)
        return retry


def probe(api, rows):
    deadline = int(time.time()) + MAX_WAIT
    client = PrivacyChecks(api, rows, deadline)
    for _ in range(2):
        ok, _state = normal.visibility(client, rows, deadline)
        require(ok and set(client.stamps) == set(routes()), 'Physical checkpoint visibility remains unconfirmed')
        if min(client.stamps.values()) >= time.time()-60:
            return client.stamps
    raise ValueError('Privacy checks did not converge within one fresh observation window')


def download_archive(api):
    if len(PARTS) == 1:
        api.download(PART, PART_BYTES, PART_SHA, None)
        return
    combined = hashlib.sha256()
    class Sink:
        def __init__(self):
            self.size = 0
        def write(self, block):
            combined.update(block)
            self.size += len(block)
    sink = Sink()
    for part in PARTS:
        api.download(part['id'], part['bytes'], part['sha256'], sink)
    require(sink.size == PART_BYTES and combined.hexdigest() == PART_SHA,
            'Concatenated checkpoint bytes or digest differ')


def produce(api):
    context = execution(SELECTOR, 'checkpoint-privacy')
    with read_only(api):
        job = physical_job(api, context, 'in_progress')
        before, rows = snapshot(api)
        manifest(api)
        # download() streams, counts and hashes every byte, including with no local destination.
        download_archive(api)
        observations = probe(api, rows)
        after, _ = snapshot(api)
        require(before == after, 'Draft changed during independent receipt')
    return dict(context=context, job=job['id'], snapshot=before, authenticated=[
                [aid, size, digest] for aid,_,size,digest in ASSETS], nonredirecting_404=observations)


def accept(api, selector, serialized):
    """The only supported caller wires serialized to needs.checkpoint-privacy.outputs.receipt."""
    context = execution(selector, 'admit')
    require(isinstance(serialized, str) and 0 < len(serialized) <= 8192, 'Missing independent receipt')
    receipt = json.loads(serialized)
    with read_only(api):
        job = physical_job(api, context, 'completed')
        require(encode(receipt['context']) == encode(context) and type(receipt['job']) is int and
                receipt['job'] == job['id'] and encode(receipt['authenticated']) == encode([
                    [aid, size, digest] for aid,_,size,digest in ASSETS]),
                'Receipt did not originate from this physical verifier and checkpoint')
        generation, _ = snapshot(api)
        require(generation == receipt['snapshot'], 'Original Draft or checkpoint assets changed after verification')
        doc = manifest(api)
    stamps = receipt['nonredirecting_404']
    now = int(time.time())
    require(isinstance(stamps, dict) and set(stamps) == set(routes()) and
            all(type(t) is int and epoch(job['started_at']) <= t <= epoch(job['completed_at']) and
                0 <= now-t <= FRESH for t in stamps.values()), 'Missing, stale or impossible private receipt observations')
    return doc


def configure(selector):
    """Select one immutable contract before producing or consuming a receipt."""
    import s1_209_parent
    selected = s1_209_parent.pinned(selector.get('origin_run')) if isinstance(selector, dict) else None
    require(selected is not None and selector == selected.SELECTOR, 'Unreviewed private receipt checkpoint')
    global ORIGIN, HEAD, MANIFEST, PART, MANIFEST_SHA, PART_SHA, PART_BYTES, SELECTOR, STEM, ASSETS, ORDINAL, MANIFEST_SIZE, PARTS
    ORIGIN, HEAD, MANIFEST = selected.RUN, selected.HEAD, selected.MANIFEST
    MANIFEST_SHA, PART_SHA, PART_BYTES = selected.MANIFEST_SHA, selected.SHA, selected.SIZE
    SELECTOR, ORDINAL = selected.SELECTOR, selected.ORDINAL
    STEM = f'r209-{ORIGIN}-a1-s{ORDINAL:02}-'
    MANIFEST_SIZE = getattr(selected, 'MANIFEST_SIZE', 818)
    pieces = selected.PARTS if hasattr(selected, 'PARTS') else ((selected.PART, selected.SIZE, selected.SHA),)
    PART = pieces[0][0]
    PARTS = tuple(dict(id=aid, name=STEM+f'p{i:02}', bytes=size, sha256=digest)
                  for i, (aid,size,digest) in enumerate(pieces))
    ASSETS = ((MANIFEST, STEM+'manifest.json', MANIFEST_SIZE, MANIFEST_SHA),) + tuple(
        (p['id'],p['name'],p['bytes'],p['sha256']) for p in PARTS)


if __name__ == '__main__':
    configure(json.loads(json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())['inputs']['resume']))
    certificate = produce(normal.b.auth_api())
    normal.b.output(receipt=encode(certificate))
