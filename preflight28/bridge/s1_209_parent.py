"""Bind the one frozen S1 to its reviewed checkpoint consumers."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

RUN = 46321411129
HEAD = 'e387d30782c3eae6c4f694c05541ef697c9f348e'
MANIFEST = 810715359
MANIFEST_SHA = '0bfd26b76084fe562202b180d13f613bbff7ea669f4e45c771cadb967ba1743c'
PART = 810713794
SHA = '0d379ba57c45399b848e0e2b87f450a7dbeb1729a8d8b699427eed65af8f290d'
IDENTITY = '734ddfebcc1c410f3d95a749f6286585683102158fdc51baf108aec4ed1230af'
SIZE = 1258776866
GENESIS = '6e663c1c38ae4dc14987b1086d24472e87adcdc5211f93eefeca2cbf8cdd9612'
CLAIM = 810230245
CLAIM_SHA = 'abd80020ec4239d192299e83d9a1d0dbfa81d7b683efbd8e5269e59cbc71739a'
SELECTOR = {'origin_run': RUN, 'ordinal': 1, 'manifest_id': MANIFEST, 'manifest_sha': MANIFEST_SHA}
ORDINAL = 1
REMAINING = 50282
CLAIM_NAME = 'bare-personal-209-after-46174169378-claim.json'
ROOT = Path(__file__).resolve().parents[2]

# These two Git trees are the original producer and the first reviewed reader.
PRIOR_TREES = {'997e8d397ec7aa64d74a7061a49cb1173cfe7ea4', '09536b61762eac13b2dd27918a0b739a41b744e3'}
COMPATIBLE_TREE = '48f9051c27874eebe329f233e3786d8011de19f45da9982a959889ebe6ebbdd9'
REVIEWED_RESTORE = 'a3f12ee186f3449e7c69a0e5cf2b250dc9cee3e4348128bcca4fcf5845b68b39'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def restore_tree_digest(head):
    """Hash the complete Git tree, normalizing only this digest's own literal."""
    listing = subprocess.check_output(['git', '-C', str(ROOT), 'ls-tree', '-rz', '--full-tree', head])
    h = hashlib.sha256()
    seen = False
    for entry in listing.split(b'\0'):
        if not entry:
            continue
        attrs, path = entry.split(b'\t', 1)
        if path == b'preflight28/bridge/s1_209_parent.py':
            mode, kind, oid = attrs.split()
            require(not seen and (mode, kind) == (b'100644', b'blob'), 'Invalid continuation verifier')
            contents = subprocess.check_output(['git', '-C', str(ROOT), 'cat-file', 'blob', oid.decode('ascii')])
            pattern = rb"(?m)^REVIEWED_RESTORE = '[0-9a-f]{64}'$"
            contents, count = re.subn(pattern, b"REVIEWED_RESTORE = '<digest>'", contents)
            require(count == 1, 'Expected exactly one continuation digest')
            attrs = mode + b' ' + kind + b' sha256:' + hashlib.sha256(contents).hexdigest().encode('ascii')
            seen = True
        h.update(attrs + b'\t' + path + b'\0')
    require(seen, 'Missing continuation verifier')
    return h.hexdigest()


def compatible_tree(head):
    tree = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', head+'^{tree}'], text=True).strip()
    if tree in PRIOR_TREES or restore_tree_digest(head) == REVIEWED_RESTORE:
        return COMPATIBLE_TREE
    return None


def verify_checkout(head):
    require(isinstance(head, str) and re.fullmatch('[0-9a-f]{40}', head) and
            subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD']).decode().strip() == head,
            'Checkpoint continuation requires its exact checked-out Git commit')
    require(compatible_tree(head) == COMPATIBLE_TREE, 'Checkpoint producer and consumer build inputs differ')


def expected_head(origin, ordinal, head, manifest_id, manifest_sha):
    import s2_209_parent
    import s6_209_parent
    if origin == s6_209_parent.RUN and head != s6_209_parent.HEAD:
        return s6_209_parent.expected_head(origin, ordinal, head, manifest_id, manifest_sha)
    if origin == s2_209_parent.RUN and head != s2_209_parent.HEAD:
        return s2_209_parent.expected_head(origin, ordinal, head, manifest_id, manifest_sha)
    if origin != RUN or head == HEAD:
        return head
    require((ordinal, manifest_id, manifest_sha) == (1, MANIFEST, MANIFEST_SHA),
            'Only the retained S1 manifest may cross this producer revision')
    verify_checkout(head)
    return HEAD


def verify_manifest(record):
    import s2_209_parent
    import s6_209_parent
    if record.get('run') == s6_209_parent.RUN:
        return s6_209_parent.verify_manifest(record)
    if record.get('run') == s2_209_parent.RUN:
        return s2_209_parent.verify_manifest(record)
    # The descriptor carries the parsed object. Its canonical bytes must still
    # represent the original downloaded document on the ordinary compiler VM.
    canonical = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')
    require(hashlib.sha256(canonical).hexdigest() == MANIFEST_SHA and
            record['parts'] == [{'id': PART, 'name': f'r209-{RUN}-a1-s01-p00', 'bytes': SIZE, 'sha256': SHA}]
            and record['sha256'] == SHA and record['identity'] == IDENTITY and record['producer_sha'] == HEAD,
            'Retained S1 descriptor or archive identity differs from the original manifest')


def pinned(origin):
    import sys
    import s2_209_parent
    import s6_209_parent
    if origin == s6_209_parent.RUN:
        return s6_209_parent
    if origin == RUN:
        return sys.modules[__name__]
    if origin == s2_209_parent.RUN:
        return s2_209_parent
    return None
