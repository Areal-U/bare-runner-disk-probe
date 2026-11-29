"""Preserve the exact sealed ZIP of one completed run in its registered owner Draft."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'preflight28' / 'bridge'))
import bridge
import normal
from storage_admission import public_host

RUN = 46174169378
ATTEMPT = 1
HEAD = '71f6e5c973f5b8450d87a65f747cb8bb016b8b74'
TREE = '6b86e6cd8fb782ca163983c7b0eb82a190da88f7'
ARTIFACT = 15281023155
TOTAL = 1_259_403_865
DIGEST = 'e937ac0714259077bad29524ebee68f76fa8d5161e63860137e7402dcffcde9f'
REPO_ID = 1450926240
BRANCH = 'bare-209-zip-preserve-15281023155'
NAME = 'r209-46174169378-a1-s01-outcome'
PREFIX = NAME + '-15281023155-zip'
CHUNK = 256 * 1024**2
BLOCK = 1024**2
require = bridge.require


def layout():
    for index, offset in enumerate(range(0, TOTAL, CHUNK)):
        yield f'p{index:02}', offset, min(CHUNK, TOTAL - offset)


def job_guard(api):
    env = os.environ
    require(env['GITHUB_EVENT_NAME'] == 'workflow_dispatch'
            and env['GITHUB_REF'] == 'refs/heads/' + BRANCH and env['GITHUB_SHA'] == env['EXPECTED_HEAD']
            and env['LEGACY_TRIAL'].lower() == env['LEGACY_RECLAIM'].lower() == 'false'
            and env['GITHUB_REPOSITORY'] == bridge.REPO and env['GITHUB_ACTOR'] == 'Areal-U'
            and env['GITHUB_TRIGGERING_ACTOR'] == 'Areal-U'
            and env['RUNNER_ARCH'] == 'X64' and env['BARE_GENERATION'] == '2.0.9',
            'Unexpected recovery dispatch, actor, ref, runner or reviewed head')
    public_host(api.metadata(api.BASE), env['RUNNER_ENVIRONMENT'])
    require(api.metadata(api.BASE + '/git/commits/' + HEAD)['tree']['sha'] == TREE, 'Origin tree changed')
    run = api.metadata(f'{api.BASE}/actions/runs/{RUN}')
    require((run['id'], run['run_attempt'], run['head_sha'], run['head_branch'], run['path'],
             run['status'], run['conclusion'], run['repository']['id'], run['head_repository']['id'])
            == (RUN, ATTEMPT, HEAD, 'bare-coexist-v2.0.9', '.github/workflows/bare-checkpoint-transfer.yml',
                'completed', 'failure', REPO_ID, REPO_ID), 'Source is not the pinned completed attempt')


def check_source(row, now):
    run = row['workflow_run']
    require((row['id'], row['name'], row['size_in_bytes'], row['digest'], run['id'], run['head_sha'],
             run['head_branch'], run['repository_id'], run['head_repository_id'])
            == (ARTIFACT, NAME, TOTAL, 'sha256:' + DIGEST, RUN, HEAD, 'bare-coexist-v2.0.9', REPO_ID, REPO_ID),
            'Source Artifact receipt mismatch')
    require(row['expired'] is False and datetime.fromisoformat(row['expires_at'].replace('Z', '+00:00')) > now,
            'Source Artifact has expired')


def download_origin(api, path):
    check_source(api.metadata(f'{api.BASE}/actions/artifacts/{ARTIFACT}'), datetime.now(timezone.utc))
    require(shutil.disk_usage(path.parent).free >= TOTAL + 256 * 1024**2, 'Insufficient runner scratch space')
    # curl receives the token over stdin, strips it on cross-origin redirects, and never prints the temporary URI.
    config = f'header = "Authorization: Bearer {os.environ["GH_TOKEN"]}"\n'
    url = f'https://api.github.com{api.BASE}/actions/artifacts/{ARTIFACT}/zip'
    result = subprocess.run(['curl', '--disable', '--silent', '--fail', '--location', '--proto', '=https',
                             '--proto-redir', '=https', '--max-redirs', '4', '--max-time', '600',
                             '--max-filesize', str(TOTAL), '--output', str(path), '--config', '-', url],
                            input=config.encode(), stderr=subprocess.DEVNULL)
    require(result.returncode == 0, f'Exact raw Actions ZIP download failed (curl {result.returncode})')


def checksums(stream):
    whole, parts = hashlib.sha256(), []
    for suffix, offset, size in layout():
        part, left = hashlib.sha256(), size
        while left:
            data = stream.read(min(BLOCK, left))
            require(data, 'Truncated source ZIP')
            left -= len(data)
            part.update(data)
            whole.update(data)
        parts.append((suffix, offset, size, part.hexdigest()))
    require(not stream.read(1) and whole.hexdigest() == DIGEST, 'Source ZIP size or SHA mismatch')
    return parts


def rows(api):
    release = normal.list_private(api)
    allowed = {f'{PREFIX}-{s}{retry}' for s, _, _ in layout() for retry in ('', '-retry1')}
    require(all(a['name'] in allowed for a in release['assets'] if a['name'].startswith(PREFIX)),
            'Unexpected member in the recovery namespace')
    found = {}
    for suffix, _, size in layout():
        name = f'{PREFIX}-{suffix}'
        matched = [a for a in release['assets'] if a['name'] in (name, name + '-retry1')]
        for a in matched:
            require((a['state'] == 'starter' and a['size'] == 0) or a['state'] == 'uploaded',
                    'Ambiguous existing upload')
        present = [a for a in matched if a['state'] == 'uploaded']
        require(len(present) <= 1, 'Duplicate uploaded recovery part')
        if present:
            row, = present
            sha = row['digest'].removeprefix('sha256:')
            require(bridge.sha(sha), 'Invalid service digest')
            found[suffix] = api.asset_info(release, row['name'], size, sha, row['id'])
    return release, found


def preserve(api, directory):
    release, existing = rows(api)
    wanted = list(layout())
    if len(existing) == len(wanted):
        print('All named parts exist. Independent readback must establish their complete ZIP digest.', flush=True)
        return
    require(len(release['assets']) + 2 * (len(wanted) - len(existing)) <= 1000, 'Insufficient owner Draft slots')
    path = directory / 'sealed.zip'
    download_origin(api, path)
    with path.open('rb') as stream:
        parts = checksums(stream)
        print(f'origin_verified artifact={ARTIFACT} bytes={TOTAL} sha256={DIGEST}', flush=True)
        # A conflicting pre-existing part must stop this run before any write.
        for suffix, _, _, digest in parts:
            if suffix in existing:
                require(existing[suffix]['digest'] == 'sha256:' + digest, 'Existing private part differs')
        for suffix, offset, size, digest in parts:
            _, current = rows(api)
            if suffix in current:
                require(current[suffix]['digest'] == 'sha256:' + digest, 'Conflicting concurrent part')
                continue
            part = normal.put(suffix, stream, offset, size, digest, origin_prefix=PREFIX)
            print('sealed_part=' + json.dumps(part, sort_keys=True), flush=True)


def verify(api):
    _, saved = rows(api)
    require(len(saved) == len(list(layout())), 'Private ZIP is incomplete')
    whole = hashlib.sha256()
    count = 0
    class Sink:
        def write(self, chunk):
            nonlocal count
            count += len(chunk)
            whole.update(chunk)
    ordered = []
    receipt = []
    for suffix, _, size in layout():
        row = saved[suffix]
        sha = row['digest'][7:]
        api.download(row['id'], size, sha, Sink())
        receipt.append({'name': row['name'], 'id': row['id'], 'bytes': size, 'sha256': sha})
        ordered.append(row)
    require(count == TOTAL and whole.hexdigest() == DIGEST, 'Reassembled owner Draft ZIP differs')
    _, after = rows(api)
    require(all((after[k]['id'], after[k]['digest']) == (r['id'], r['digest']) for k, r in saved.items()),
            'Draft parts changed during independent readback')
    print('independent_zip_readback=' + json.dumps({'source': ARTIFACT, 'run': RUN, 'attempt': ATTEMPT,
          'draft': bridge.RELEASE, 'bytes': count, 'sha256': whole.hexdigest(), 'parts': receipt},
          sort_keys=True), flush=True)
    private, observations = normal.visibility(api, ordered, time.time() + 300)
    print('private_visibility=' + json.dumps(observations, sort_keys=True), flush=True)
    require(private, 'Independent anonymous privacy probes incomplete')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('mode', choices=('preserve', 'verify'))
    args = p.parse_args()
    api = bridge.auth_api()
    job_guard(api)
    if args.mode == 'verify':
        verify(api)
    else:
        with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as directory:
            preserve(api, Path(directory))


if __name__ == '__main__':
    main()
