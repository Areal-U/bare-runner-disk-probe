"""Issue and consume two finite reads of the exact public Ubuntu inputs for this S1 continuation."""
import http.client
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'preflight28/bridge')]
import apt_index_seed as indexes
import apt_package_seed as packages
import bridge as b
import s1_209_parent as parent

# Dedicated, unpublished releases owned by the repository owner; unrelated to personal delivery.
# For an unnumbered release, the exact owner permalink is resolved and re-read by ID.
INPUTS = (
    (indexes, 'bare-apt-indexes', 463001517, 811490022, 'untagged-5b5616eb040e35ec20b7',
     'Bare 2.0.9 — verified Ubuntu package indexes (private staging)'),
    (packages, 'bare-apt-packages', None, None, 'untagged-808bb8415d5be0893998',
     'Bare 2.0.9 — verified Ubuntu build package set (private staging)'),
)
REFS = {'verify-checkpoint': 'refs/heads/bare-209-s2-apt-recovery-20261201', 'build-apk': 'refs/heads/bare-coexist-v2.0.9'}


def scope(mode, env=os.environ):
    from precompile_cold import parse_selector
    ref = REFS[mode]
    event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())
    selector = parse_selector(event['inputs'].get('resume'))
    retained = parent.pinned(selector.get('origin_run')) if isinstance(selector, dict) else None
    b.require(retained is not None and selector == retained.SELECTOR, 'Unreviewed Ubuntu input checkpoint')
    b.require(event['inputs']['mode'] == mode and
              event['repository']['id'] == 1450926240 and (event['sender']['id'], event['sender']['login']) == (292261483, 'Areal-U') and
              env['GITHUB_REPOSITORY'] == b.REPO and env['GITHUB_ACTOR'] == 'Areal-U' and env['GITHUB_REF'] == ref and
              env['GITHUB_WORKFLOW_REF'] == f'{b.REPO}/.github/workflows/bare-checkpoint-transfer.yml@{ref}' and
              env['BARE_GENERATION'] == '2.0.9' and env['GITHUB_EVENT_NAME'] == 'workflow_dispatch' and
              env['GITHUB_RUN_ATTEMPT'] == '1' and re.fullmatch(r'[1-9][0-9]{0,18}', env['GITHUB_RUN_ID']) and
              env['GITHUB_SHA'] == env['R28_HEAD_SHA'] and env['R209_GENESIS'] == parent.GENESIS, 'Foreign Ubuntu input request')
    parent.verify_checkout(env['GITHUB_SHA'])
    n = int(env['R28_SLOT'])
    if n == retained.ORDINAL + 1:
        b.require(env['R28_PARENT_RUN'] == str(retained.RUN) and env['R28_PARENT_MANIFEST'] == str(retained.MANIFEST) and
                  env['R28_PARENT_MANIFEST_SHA'] == retained.MANIFEST_SHA and env['R28_PARENT_SHA'] == retained.SHA and
                  env['R28_PARENT_IDENTITY'] == retained.IDENTITY, 'Different initial Ubuntu input parent')
    else:
        # The ordinary bridge independently verifies the same-run manifest and its receipt before issuing.
        b.require(mode == 'build-apk' and retained.ORDINAL + 2 <= n <= 99 and env['R28_PARENT_RUN'] == '' and
                  re.fullmatch(r'[1-9][0-9]*', env['R28_PARENT_MANIFEST']) and b.sha(env['R28_PARENT_MANIFEST_SHA']) and
                  b.sha(env['R28_PARENT_SHA']) and b.sha(env['R28_PARENT_IDENTITY']), 'Different subsequent Ubuntu input parent')
    return {'run': int(env['GITHUB_RUN_ID']), 'head': env['GITHUB_SHA'], 'attempt': 1, 'ordinal': n,
            'parent_manifest': int(env['R28_PARENT_MANIFEST']), 'parent_sha': env['R28_PARENT_SHA'], 'mode': mode}


def identity(api, pin, record):
    spec, _, fixed_release, fixed_asset, tag, title = pin
    rid = record['id']
    b.require(type(rid) is int and rid > 0 and rid != b.RELEASE and (fixed_release is None or rid == fixed_release) and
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
    if rid is None:
        permalink = f'https://github.com/{b.REPO}/releases/tag/{pin[4]}'
        seen = set()
        matches = []
        for page in range(1, 41):
            rows = api.metadata(f'{api.BASE}/releases?per_page=5&page={page}')
            b.require(isinstance(rows, list) and len(rows) <= 5, 'Invalid Ubuntu seed listing')
            for row in rows:
                b.require(type(row['id']) is int and row['id'] not in seen, 'Repeated release in Ubuntu seed lookup')
                seen.add(row['id'])
                if row['html_url'] == permalink or row.get('tag_name') == pin[4]:
                    matches.append(identity(api, pin, row))
            if len(rows) < 5:
                break
        else:
            raise ValueError('Incomplete Ubuntu seed lookup')
        b.require(len(matches) == 1, 'Missing or ambiguous Ubuntu seed')
        rid, aid = matches[0]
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
                      type(row['release']) is int and row['release'] > 0 and row['release'] != b.RELEASE and
                      type(row['asset']) is int and row['asset'] > 0 and (rid is None or row['release'] == rid) and
                      (aid is None or row['asset'] == aid) and (row['size'],row['sha256']) == (spec.SIZE,spec.SHA),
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
    binding = scope('verify-checkpoint')
    temp = Path(os.environ['RUNNER_TEMP'])
    b.ROOT = temp / 'bare-ubuntu-lease-test'
    raw, sealed = b.ROOT / 'input.json', b.ROOT / 'input.cms'
    if mode == 'trial-issue':
        b.ROOT.mkdir(mode=0o700)
        b.keygen()
        stage_tools()
        import transfer
        record = dict(binding=binding, worker_fpr=b.fingerprint(b.ROOT/'public.pem'), lease_ends=int(time.time())+1200,
                      ubuntu_inputs=issue(transfer))
        raw.write_text(json.dumps(record))
        try:
            b.encrypt(b.ROOT/'public.pem', raw, sealed)
        finally:
            raw.unlink(missing_ok=True)
    else:
        b.require(not raw.exists(), 'Unexpected existing plaintext input descriptor')
        try:
            b.decrypt(sealed, raw)
            record = json.loads(raw.read_bytes())
            b.require(record['binding'] == binding and record['worker_fpr'] == b.fingerprint(b.ROOT/'public.pem'),
                      'Wrong trial Ubuntu recipient, run or parent')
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
    elif len(sys.argv) == 2 and sys.argv[1] in ('trial-issue','trial-receive'):
        trial(sys.argv[1])
    else:
        raise SystemExit('Expected receive, trial-issue or trial-receive')
