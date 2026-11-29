"""Cold replacement of the failed first slot whose original sealed ZIP is retained."""
import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode

from checkpoint209 import require

RUN = 46174169378
ORIGIN = json.loads(Path(__file__).with_name(f'preserved-{RUN}.json').read_bytes())
HEAD = ORIGIN['run']['head_sha']
TREE = ORIGIN['tree']
SELECTOR = {'kind': 'preserved-checkpoint-cold', 'origin_run': RUN}
LEDGER_SHA = 'b0bee33cad2046bd8c9b82a7bf6532dc76a6df25457cefda2b49251e20da2005'
CLAIM_COMMITMENT = 'db5d26a01391b974e84dce24c036c2be2f8f931d87e53437605ee5d3ae1a0273'
ZIP_SHA = 'e937ac0714259077bad29524ebee68f76fa8d5161e63860137e7402dcffcde9f'
ZIP_ID = 15281023155
STEM = f'r209-{RUN}-a1-s01-'
PARTS_COMMITMENT = '37736becba4de9c15b9dac55a2fb6460c13e7841ac47d8730c86e3284cbca213'
RESCUE = ORIGIN['rescue']['id']


def check_jobs(api, run, known):
    path = f"{api.BASE}/actions/runs/{run['id']}/attempts/1/jobs?per_page=100&page=1"
    view = api.metadata(path)
    rows = view['jobs']
    expected = {j['id']: j for j in known}
    require(type(view['total_count']) is int and view['total_count'] == len(rows) == len(expected)
            and {j['id'] for j in rows} == expected.keys(), 'Incomplete prior job inventory')
    for j in rows:
        failures = [[s['number'], s['name']] for s in j['steps'] if s['conclusion'] == 'failure']
        source = expected[j['id']]
        require(j['run_attempt'] == 1 and j['head_sha'] == run['head_sha'] and j['run_id'] == run['id']
                and j['status'] == 'completed' and j['name'] == source['name']
                and j['conclusion'] == source['conclusion'] and failures == source['failed_steps'],
                'Previous worker, receiver, readback or subsequent slot result changed')


def evidence(api, release, now, branch, storage, instant, repo_id):
    path = f'{api.BASE}/actions/runs/{RUN}'
    check_jobs(api, ORIGIN['run'], ORIGIN['jobs'])
    saved = api.metadata(f'{api.BASE}/actions/runs/{RESCUE}')
    require(all(saved.get(k) == v for k, v in ORIGIN['rescue'].items())
            and saved['repository']['id'] == saved['head_repository']['id'] == repo_id,
            'Original sealed ZIP has no successful pinned independent readback')
    check_jobs(api, saved, ORIGIN['rescue_jobs'])
    expected = {a['id']: a for a in ORIGIN['artifacts']}

    def source_artifacts(request):
        page = api.metadata(path + '/artifacts?' + request.split('?', 1)[1])
        for row in page['artifacts']:
            item = expected.get(row['id'])
            origin = row['workflow_run']
            require(item and all(row.get(k) == v for k, v in item.items()) and
                    origin['id'] == RUN and origin['head_sha'] == HEAD and origin['head_branch'] == branch
                    and origin['repository_id'] == origin['head_repository_id'] == repo_id,
                    'Unexpected prior artifact; reconcile potential material before recomputing')
        return page

    observed = storage.receipt_rows(source_artifacts)
    require(all(i in observed or now >= instant(row['expires_at']) for i, row in expected.items()),
            'Missing original artifact before expiry')
    # The rescue receiver already read every byte privately. Recheck the exact
    # immutable five physical IDs, lengths and digests without another 1.26 GB GET.
    names = {f'{STEM}outcome-{ZIP_ID}-zip-p{i:02}' for i in range(5)}
    matched = {a['name']: a for a in release['assets'] if a['name'] in names}
    require(matched.keys() == names, 'Missing a retained private ZIP part')
    parts = []
    for name in sorted(names):
        a = matched[name]
        digest = a['digest'].removeprefix('sha256:')
        api.asset_info(release, name, a['size'], digest, a['id'])
        parts.append([a['id'], a['size'], digest])
    commitment = hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()
    require(commitment == PARTS_COMMITMENT, 'Retained private ZIP part identity, size or digest changed')
    prefixes = (f'r209-{RUN}-', f'bare-personal-209-{RUN}-', f'bare-personal-209-terminal-{RUN}-')
    require(all(row['name'] in names for row in release['assets'] if row['name'].startswith(prefixes)),
            'The prior slot has another private output; inspect it before recomputing')
    for prefix in prefixes:
        query = urlencode(dict(ref='refs/heads/' + branch, key=prefix, per_page=100))
        cache = api.metadata(f'{api.BASE}/actions/caches?{query}')
        require(type(cache['total_count']) is int and cache['total_count'] == 0 and cache['actions_caches'] == [],
                'Previous producer cache requires reconciliation before recomputing')
