"""Issue and consume two finite reads of the exact public Ubuntu inputs for the current 2.0.10 run."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'preflight28/bridge')]
import apt_index_seed as indexes
import apt_package_seed as packages
import bridge as b
import resume_parent210
from campaign import REFS, dispatch

# Dedicated, unpublished releases owned by the repository owner; unrelated to personal delivery.
# The physical IDs bind reusable Ubuntu inputs. Neither release contains build output.
INPUTS = (
    (indexes, 'bare-apt-indexes', 463001517, 811490022, 'untagged-5b5616eb040e35ec20b7',
     'Bare 2.0.9 — verified Ubuntu package indexes (private staging)'),
    (packages, 'bare-apt-packages', 463017719, 811555507, 'untagged-808bb8415d5be0893998',
     'Bare 2.0.9 — verified Ubuntu build package set (private staging)'),
)
TRIAL_JOB = 'Verify 2.0.10 inputs on a standard runner'


def scope(mode, env=os.environ):
    ref = REFS[mode]
    event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    inputs = event['inputs']
    genesis = hashlib.sha256((HERE / 'upstream-lock.json').read_bytes()).hexdigest()
    head = env['GITHUB_SHA']
    b.require(dispatch(env, event) == mode and re.fullmatch(r'[1-9][0-9]{0,18}', env['GITHUB_RUN_ID']) and
              head == env['R28_HEAD_SHA'] and
              subprocess.check_output(['git', '-C', str(HERE), 'rev-parse', 'HEAD'], text=True).strip() == head,
              'Foreign Ubuntu input request')
    if mode == 'verify-inputs':
        b.require(not any(inputs.get(k) for k in ('ticket_id','ticket_sha','owner_alias_sha')) and
                  not env.get('R28_PARENT_RUN') and not env.get('R28_PARENT_MANIFEST') and
                  env.get('R209_GENESIS', genesis) == genesis, 'Trial takes no production receipt or parent')
        return dict(run=int(env['GITHUB_RUN_ID']), attempt=1, head=head, mode=mode, ref=ref, genesis=genesis)
    slot = int(env['R28_SLOT'])
    manifest = env['R28_PARENT_MANIFEST']
    b.require(env['R209_GENESIS'] == genesis, 'Foreign Ubuntu input genesis')
    resume_parent210.parent_run(env, inputs)
    if slot == 1:
        b.require(not manifest and not env['R28_PARENT_MANIFEST_SHA'] and
                  env['R28_PARENT_SHA'] == env['R28_PARENT_IDENTITY'] == genesis, 'Wrong cold Ubuntu genesis')
    else:
        # The bridge verifies the selected private manifest before issuing either read.
        b.require(2 <= slot <= 99 and re.fullmatch(r'[1-9][0-9]{0,18}', manifest) and
                  b.sha(env['R28_PARENT_MANIFEST_SHA']) and b.sha(env['R28_PARENT_SHA']) and
                  b.sha(env['R28_PARENT_IDENTITY']) and genesis not in (env['R28_PARENT_SHA'],env['R28_PARENT_IDENTITY']),
                  'Wrong Ubuntu input parent')
    return dict(run=int(env['GITHUB_RUN_ID']), attempt=1, head=head, mode=mode, ref=ref, genesis=genesis,
                ordinal=slot, parent_manifest=int(manifest) if manifest else None, parent_sha=env['R28_PARENT_SHA'])


def identity(api, pin, record):
    spec, _, fixed_release, fixed_asset, tag, title = pin
    rid = record['id']
    b.require(type(rid) is int and rid > 0 and rid != b.RELEASE and rid == fixed_release and
              record['url'] == f'https://api.github.com{api.BASE}/releases/{rid}' and
              record['html_url'] == f'https://github.com/{b.REPO}/releases/tag/{tag}' and
              record.get('tag_name') in (None, '', tag) and record['name'] == title and record['draft'] is True and
              record['published_at'] is None and api.is_owner(record['author']) and len(record['assets']) == 1,
              'Changed or non-dedicated Ubuntu seed release')
    item = api.asset_info(record, spec.SOURCE, spec.SIZE, spec.SHA, fixed_asset)
    b.require(type(item['id']) is int and api.is_owner(item['uploader']), 'Different Ubuntu input asset uploader')
    return rid, item['id']


def resolve(api, pin):
    rid, aid = pin[2:4]
    b.require(identity(api, pin, api.metadata(f'{api.BASE}/releases/{rid}')) == (rid, aid),
              'Ubuntu release or asset ID changed before issuance')
    return rid, aid


def endpoint(url):
    b.require(isinstance(url, str) and len(url) <= 16384 and url.isascii() and
              all(0x20 < ord(c) < 0x7f for c in url), 'Malformed scoped Ubuntu endpoint')
    return b.endpoint(url)


def issue(api):
    rows = []
    for pin in INPUTS:
        spec = pin[0]
        rid, aid = resolve(api, pin)
        conn, response = api.request(api.API, 'GET', f'{api.BASE}/releases/assets/{aid}', auth=True, accept='application/octet-stream')
        try:
            b.require(response.status == 302, 'Scoped Ubuntu input GET unavailable')
            url = response.getheader('Location', '')
            endpoint(url)
        finally:
            conn.close()
        b.require(identity(api, pin, api.metadata(f'{api.BASE}/releases/{rid}')) == (rid, aid),
                  'Ubuntu input changed during lease issuance')
        rows.append(dict(release=rid, asset=aid, size=spec.SIZE, sha256=spec.SHA, url=url))
        print(f'Bound Ubuntu input release={rid} asset={aid} bytes={spec.SIZE} sha256={spec.SHA}', flush=True)
    return rows


def receive(rows, temp, deadline, connect=http.client.HTTPSConnection):
    b.require(not os.environ.get('GH_TOKEN') and not os.environ.get('GITHUB_TOKEN'), 'Ubuntu download must be uncredentialled')
    b.require(type(deadline) is int and time.time() < deadline <= time.time() + 1200 and isinstance(rows, list) and
              len(rows) == len(INPUTS), 'Missing or expired Ubuntu input lease')
    with tempfile.TemporaryDirectory(dir=temp, prefix='bare-ubuntu-') as tmp:
        staged = []
        for pin, row in zip(INPUTS, rows, strict=True):
            spec, destination, rid, aid, _, _ = pin
            b.require(not os.path.lexists(temp / destination) and set(row) == {'release','asset','size','sha256','url'} and
                      type(row['release']) is int and row['release'] > 0 and row['release'] == rid and
                      type(row['asset']) is int and row['asset'] == aid and (row['size'],row['sha256']) == (spec.SIZE,spec.SHA),
                      'Foreign Ubuntu input descriptor or existing destination')
            url = endpoint(row['url'])
            b.require(time.time() < deadline, 'Expired Ubuntu asset lease')
            path = Path(tmp) / spec.SOURCE
            conn = connect(url.netloc, timeout=min(90, max(1, int(deadline-time.time()))))
            try:
                conn.request('GET', url.path + '?' + url.query, headers={'User-Agent':'bare-ubuntu-snapshot-receiver'})
                response = conn.getresponse()
                b.require(response.status == 200, 'Scoped Ubuntu asset read failed')
                total = 0
                with path.open('xb') as out:
                    while block := response.read(1024*1024):
                        total += len(block)
                        b.require(total <= spec.SIZE and time.time() < deadline, 'Oversized or expired Ubuntu asset read')
                        out.write(block)
                b.require(total == spec.SIZE, 'Incomplete Ubuntu asset read')
            except (OSError, http.client.HTTPException):
                raise ValueError('Failed to read the scoped Ubuntu object') from None
            finally:
                conn.close()
            target = Path(tmp) / destination
            spec.unpack(path, target)  # Checks the complete ZIP SHA and every entry before exposing the directory.
            path.unlink()
            staged.append((target, temp / destination))
        b.require(len({r['asset'] for r in rows}) == len(rows) and len({r['release'] for r in rows}) == len(rows) and
                  time.time() < deadline, 'Duplicate or expired Ubuntu input')
        for source, target in staged:
            source.rename(target)
        print('Verified and staged both fixed Ubuntu inputs without repository credentials', flush=True)


def trial(mode):
    from prepare import stage_tools
    binding = scope('verify-inputs')
    temp = Path(os.environ['RUNNER_TEMP'])
    b.ROOT = temp / 'bare-ubuntu-lease-test'
    public, holder = b.ROOT / 'public.pem', b.ROOT / 'holder.json'
    raw, sealed = b.ROOT / 'input.json', b.ROOT / 'input.cms'
    issuer = mode == 'trial-issue'
    b.require(os.environ['GITHUB_JOB'] == ('issue-inputs' if issuer else 'verify-inputs'), 'Wrong trial job')
    if mode == 'trial-key':
        b.ROOT.mkdir(mode=0o700)
        b.keygen()
    if mode != 'trial-receive':
        sys.path.insert(0, str(HERE.parent / 'preflight28/limits'))
        from guard import active_job
        check, started = active_job(suffix=TRIAL_JOB)
        worker = dict(binding=binding, check_run=check, started=started, job='verify-inputs',
                      worker_fpr=b.fingerprint(public))
        if mode == 'trial-key':
            holder.write_text(json.dumps(worker))
            return
        b.require(json.loads(holder.read_bytes()) == worker and not (b.ROOT/'key.pem').exists(),
                  'Recipient key or holder differs from the active verification runner')
        stage_tools()
        import transfer
        record = dict(holder=worker, lease_ends=int(time.time())+1200, ubuntu_inputs=issue(transfer))
        with raw.open('x') as out:
            json.dump(record, out)
        try:
            b.encrypt(public, raw, sealed)
        finally:
            raw.unlink(missing_ok=True)
    else:
        b.require(not raw.exists() and not os.environ.get('JOB_READ_TOKEN'), 'Unexpected trial receiver credential or plaintext')
        try:
            b.decrypt(sealed, raw)
            record = json.loads(raw.read_bytes())
            worker = json.loads(holder.read_bytes())
            b.require(record['holder'] == worker and worker['binding'] == binding and
                      worker['worker_fpr'] == b.fingerprint(public), 'Wrong trial recipient, run or commit')
            receive(record['ubuntu_inputs'], temp, record['lease_ends'])
        finally:
            raw.unlink(missing_ok=True)


def ordinary():
    import normal
    scope('build-apk')
    rec = normal.info()
    b.require(rec['worker_fpr'] == b.fingerprint(normal.ROOT/'public.pem'), 'Wrong ordinary Ubuntu recipient')
    receive(rec['ubuntu_inputs'], Path(os.environ['RUNNER_TEMP']), rec['lease_ends'])


if __name__ == '__main__':
    os.umask(0o077)
    sys.path.insert(0, str(HERE.parent/'preflight28/transport'))
    if sys.argv[1:] == ['receive']:
        ordinary()
    elif len(sys.argv) == 2 and sys.argv[1] in ('trial-key','trial-issue','trial-receive'):
        trial(sys.argv[1])
    else:
        raise SystemExit('Expected receive, trial-key, trial-issue or trial-receive')
