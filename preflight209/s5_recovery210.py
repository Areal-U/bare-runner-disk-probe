"""Authorize the retained S5 of run #66 as the sole external parent for a new S6."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
from datetime import datetime, timezone
from urllib.parse import urlencode

from checkpoint209 import encode, require
import recovery210 as cold
import retry210 as spent

RUN = 46917388059
HEAD = '19f2ce0b295fc8ff227bfe424cbdd54de230747c'
CLAIM = 822904362
CLAIM_SHA = '90e72b84b7e5f7ce77cbd6707d059299cb9930a940f6f5bc4cd613a7450ceadf'
CLAIM_BYTES = 1254
TICKET = 822885835
TICKET_BYTES = 1812
TICKET_SHA = '2931f29b1b59f7527e42073769d67c10f94eaee3b199b5ef4abedb7078c6ec16'
ACK = 822874459
ACK_BYTES = 1778
ACK_SHA = 'df0912d151d59a48f66564288c21ff0611f9e899e5a364a51750d0622ffb8f07'
GENESIS = cold.GENESIS
ORDINAL = 5
MANIFEST = 825767892
MANIFEST_BYTES = 965
MANIFEST_SHA = '43d3699ca18a530d11bfa3b3ba2cefbeeffed86ad8347cfe4976f41ae0b67968'
STEM = f'r210-{RUN}-a1-s05-'
SIZE = 2049456344
SHA = 'b06799d2ea141785dde5871d65967f0ace180b277a59b6c5ace4d77ea9d9a533'
IDENTITY = '5f21d5b429d6774b08bc9f9b79d6639aa5c95c0bfc008d38e45566cb1ff76a26'
PARTS = (
    (825764980, STEM+'p00', 2000000000, '8ea1a25fa359d7bc7b212aad3fb45f67016c2f770c71fa00c19b539401112945'),
    (825767621, STEM+'p01', 49456344, '8097d5fd98e4d234dac90f207f40fda08115ea70ea3a2f8ec8b485fbb0ffef6f'),
)
FRONTIER_BEFORE, REMAINING, INPUT_COUNT = 24133, 10696, 1269364
SELECTOR = dict(origin_run=RUN, ordinal=ORDINAL, manifest_id=MANIFEST, manifest_sha=MANIFEST_SHA)
REVIEW_REF = 'refs/heads/bare-personal-2.0.10-s5-review.2'
JOB = cold.JOB
STEP = 'Verify original S5 bytes and six anonymous routes'
RETRY_AT = 1796277820
CLAIMS = (cold.CLAIM, spent.CLAIM, CLAIM)
ORIGINS = (cold.RUN, spent.RUN, RUN)
HEADS = (cold.HEAD, spent.HEAD, HEAD)


def selector(raw):
    return cold.fixed_selector(raw, SELECTOR)


def expected():
    return dict(schema='bare-personal-210-checkpoint-v1', key=f'bare-personal-210-{RUN}-1-checkpoint-s5',
                run=RUN, attempt=1, ordinal=ORDINAL, producer_sha=HEAD, parent_sha='926c92a98b82273babbad369b8667cb4abfb51bdd997fd718fae41ffd7027501',
                parent_identity='a4b29f4da4fde4fa49baac7604e4957a1d503868d2e2766b89b5799a23251e46',
                proof_sha=IDENTITY, identity=IDENTITY, format='tar.zst', next_has_headroom=True, bytes=SIZE, sha256=SHA,
                parts=[dict(id=i,name=n,bytes=b,sha256=s) for i,n,b,s in PARTS])


def compatible_checkout(head):
    repo = Path(__file__).resolve().parents[1]
    git = ['git', '-C', str(repo)]
    def read(*args):
        return subprocess.check_output(git + list(args))
    require(re.fullmatch('[0-9a-f]{40}', head) and head not in HEADS and read('rev-parse','HEAD').decode().strip() == head and
            all(subprocess.run(git+['merge-base','--is-ancestor',base,head]).returncode == 0 for base in HEADS),
            'Recovery is not the reviewed descendant of all three production heads')
    collector = 'preflight28/collector/production.py'
    paths = [p for p in cold.SOURCE_PATHS if p != collector]
    before = read('ls-tree','-z',HEAD,'--',*paths)
    require(len(before.rstrip(b'\0').split(b'\0')) == len(paths) and before == read('ls-tree','-z',head,'--',*paths),
            'The source preparation, build inputs or checkpoint format changed')
    require(read('rev-parse',head+':'+collector).decode().strip() == '8a96bf7534a0421f8635659186d9224f3755bfbd' and
            read('rev-parse',head+':preflight28/control/receipt_journal.py').decode().strip() == '79e4622fe8a827fbedf4e65f7379e694d3fb2f51' and
            hashlib.sha256(cold.fixed_apk_checks(read('show',head+':preflight209/owner_apk.py').decode()).encode()).hexdigest()
            == 'b7c436b0781539b343a08032f357283aa3a2b2b2b0db17daf2e6222e73cf7a41',
            'Unexpected APK verification, receipt timestamp or independent signing change')


def check_draft(release):
    import owner
    prefix = f'r210-{RUN}-a1-s'
    forbidden = (f'bare-personal-210-terminal-{RUN}-',f'bare-personal-210-owner-{RUN}-',f'bare-personal-210-{RUN}-')
    canonical = {STEM+'manifest.json', STEM+'intent.json', *(p[1] for p in PARTS)}
    for row in release['assets']:
        name = row['name']
        if name.startswith((STEM+'manifest', STEM+'intent')) or re.match(re.escape(STEM)+r'p[0-9]', name):
            require(name in canonical, 'Conflicting S5 archive part, manifest or intent')
        if name.startswith(prefix):
            require(re.match(re.escape(prefix)+r'0[2-5]-',name) and '-apk' not in name, 'Found a later or ambiguous checkpoint asset')
        require(not name.startswith(forbidden) and name != owner.claim_name(SELECTOR), 'Terminal or successor evidence already exists')


def check_jobs_artifacts(api, *, now):
    import owner
    fixed = json.loads(Path(__file__).with_name('s5-service210.json').read_bytes())
    root = f'{api.BASE}/actions/runs/{RUN}'
    page = api.metadata(root+'/attempts/1/jobs?per_page=100')
    jobs = page['jobs']
    require(page['total_count'] == len(jobs) == len({j['id'] for j in jobs}) == 43 and
            all((j['run_id'],j['run_attempt'],j['head_sha'],j['status']) == (RUN,1,HEAD,'completed') for j in jobs) and
            sorted([j['id'],j['name'],j['conclusion']] for j in jobs if j['conclusion'] != 'skipped') == fixed['jobs'],
            'Different S5 certification, S6 stop, subsequent jobs or incomplete service inventory')
    inventory = api.metadata(root+'/artifacts?per_page=100')
    rows = inventory['artifacts']
    known = {row[0]:row for row in fixed['artifacts']}
    ids = {r['id'] for r in rows}
    require(inventory['total_count'] == len(rows) == len(ids) and
            all(known.get(r['id']) == [r['id'],r['name'],r['size_in_bytes'],r['digest'],r['expires_at']] for r in rows) and
            all(aid in ids or now >= owner.instant(row[4]) for aid,row in known.items()),
            'Unexpected APK, saved S6 output or missing unexpired transport')
    # The S5 archive was sent by packets. Earlier receipts may still exist.
    # Disallow all packets after S5 and every terminal cache of this origin.
    for prefix in (f'r210-{RUN}-',f'bare-personal-210-terminal-{RUN}-',f'bare-personal-210-owner-{RUN}-',f'bare-personal-210-{RUN}-'):
        ref = 'refs/heads/'+owner.BRANCH
        query = urlencode(dict(ref=ref,key=prefix,per_page=100))
        page = api.metadata(f'{api.BASE}/actions/caches?{query}')
        caches = page['actions_caches']
        require(page['total_count'] == len(caches) == len({c['id'] for c in caches}) and
                all(c['ref'] == ref and re.fullmatch(rf'r210-{RUN}-a1-s0[2-5]-c{CLAIM}-[0-9a-f]{{64}}-(receipt|packet)-[0-9]{{2}}', c['key'])
                    for c in caches), 'An unresolved packet or terminal cache requires recovery first')


def verify_origin(api, release):
    from s5_owner210 import verify_lineage
    prior = cold.physical_origin(api,RUN,HEAD)
    check_draft(release)
    check_jobs_artifacts(api, now=datetime.now(timezone.utc))
    verify_lineage(api,release,prior)
    return prior
