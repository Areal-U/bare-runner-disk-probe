"""Only the certified S6 of the closed S7 QC failure may cross this revision."""
import hashlib
import json
import s1_209_parent as common

RUN = 46480377137
HEAD = '9962523abd64e4a7aad8b3585893161a92053e8d'
ORDINAL = 6
REMAINING = 642
MANIFEST = 816113320
MANIFEST_SIZE = 966
MANIFEST_SHA = 'ad3e5dd3f540b8e96c4fb74c523a1dac2a93131c9d4871691e212542a1b91539'
SHA = 'fada20a8dbf6e583bedaf76982ba0c86af87514f1d9e1354f87c71ff64cd2775'
IDENTITY = '9bf3de9fdbcced24f6cf5128443a50f3882b7e00e9be58648eb551290d70485f'
SIZE = 2478617464
PARTS = (
    (816108390, 2000000000, '3abc119bb02216eab4e193c774a69a2df994db7e3856b404ec2a2ea7ae55bed9'),
    (816112174, 478617464, '55f8494765ac5ad06ab325aeb86aeec161b104e5b2e49ca255a2d14f2d462a53'),
)
GENESIS = common.GENESIS
CLAIM = 813833224
CLAIM_SHA = '1accfdb1acfb6456ead516c410b6c786e1c974bcc28fe94aa3b05c7fdd35c064'
CLAIM_NAME = 'bare-personal-209-after-46425827973-claim.json'
SELECTOR = dict(origin_run=RUN, ordinal=ORDINAL, manifest_id=MANIFEST, manifest_sha=MANIFEST_SHA)
verify_checkout = common.verify_checkout


def expected_head(origin, ordinal, head, manifest_id, manifest_sha):
    common.require(origin == RUN and (ordinal, manifest_id, manifest_sha) == (ORDINAL, MANIFEST, MANIFEST_SHA),
                   'Only the certified S6 manifest may cross this producer revision')
    verify_checkout(head)
    return HEAD


def verify_manifest(record):
    canonical = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')
    parts = [dict(id=aid, name=f'r209-{RUN}-a1-s06-p{i:02}', bytes=size, sha256=digest)
             for i, (aid, size, digest) in enumerate(PARTS)]
    common.require(hashlib.sha256(canonical).hexdigest() == MANIFEST_SHA and record['parts'] == parts and
                   record['sha256'] == SHA and record['identity'] == IDENTITY and record['producer_sha'] == HEAD and
                   record['run'] == RUN and record['ordinal'] == ORDINAL and record['attempt'] == 1,
                   'Certified S6 descriptor differs from the original manifest')
