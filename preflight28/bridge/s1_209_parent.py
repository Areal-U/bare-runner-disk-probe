"""Read the one frozen S1 across an admission-only change to the 2.0.9 workflow."""
import ast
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
ROOT = Path(__file__).resolve().parents[2]

# The regular slot, actual build inputs, compiler, packer, restore checks and
# terminal QC stay in the old tree. The paths below identify the separately
# reviewed admission change. Preserve the rest of the two shared modules too.
ADMISSION_PATHS = {
    '.github/workflows/bare-checkpoint-transfer.yml',
    'preflight209/campaign.py', 'preflight209/owner.py', 'preflight28/bridge/normal.py',
    'preflight28/bridge/s1_209_parent.py', 'preflight209/private_receipt.py',
    'preflight209/private_restore_trial.py', 'preflight209/test_private_continuation.py',
}
SHARED_MODULES = {
    'preflight28/bridge/normal.py': {'parent_read_run', 'get_manifest', 'acquire'},
    'preflight209/owner.py': {'parent_run'},
}
COMPATIBLE_TREE = '48f9051c27874eebe329f233e3786d8011de19f45da9982a959889ebe6ebbdd9'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compatible_tree(head):
    def git(*args):
        return subprocess.check_output(['git', '-C', str(ROOT), *args])

    entries = git('ls-tree', '--full-tree', '-r', '-z', head).split(b'\0')
    h = hashlib.sha256()
    for entry in entries:
        if not entry:
            continue
        attrs, raw_path = entry.split(b'\t', 1)
        path = raw_path.decode('utf-8')
        if path not in ADMISSION_PATHS:
            h.update(entry + b'\0')
            continue
        if path not in SHARED_MODULES and path not in {
                '.github/workflows/bare-checkpoint-transfer.yml', 'preflight209/campaign.py'}:
            continue
        mode, kind, oid = attrs.split()
        require((mode, kind) == (b'100644', b'blob'), 'Changed campaign file mode or type')
        source = git('cat-file', 'blob', oid).decode('utf-8')
        if path == '.github/workflows/bare-checkpoint-transfer.yml':
            # Only the trial-mode tags on slot01 and result may differ. Preserve
            # every ordinary slot input, dependency, and the terminal checker.
            anchor = '\n  slot01:\n'
            require(source.count(anchor) == 1, 'Missing or ambiguous production slot chain')
            tail = source.split(anchor)[1]
            tail = tail.removeprefix("    if: ${{ inputs.mode == 'build-apk' }}\n")
            tail = tail.replace("    if: ${{ always() && inputs.mode == 'build-apk' }}\n",
                                "    if: ${{ always() }}\n", 1)
            h.update(raw_path + b'\0' + tail.encode('utf-8') + b'\0')
        elif path == 'preflight209/campaign.py':
            anchor = '\ndef certify():\n'
            require(source.count(anchor) == 1, 'Missing or ambiguous final acceptance function')
            h.update(raw_path + b'\0' + source.split(anchor)[1].encode('utf-8') + b'\0')
        else:
            lines = source.splitlines(keepends=True)
            for node in ast.parse(source).body:
                is_parent_reader = isinstance(node, ast.FunctionDef) and node.name in SHARED_MODULES[path]
                is_import = isinstance(node, ast.Import) and ast.get_source_segment(source, node) == 'import s1_209_parent'
                if is_parent_reader or is_import:
                    lines[node.lineno-1:node.end_lineno] = [''] * (node.end_lineno - node.lineno + 1)
            h.update(raw_path + b'\0' + ''.join(lines).encode('utf-8') + b'\0')
    return h.hexdigest()


def verify_checkout(head):
    require(isinstance(head, str) and re.fullmatch('[0-9a-f]{40}', head) and
            subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD']).decode().strip() == head,
            'Checkpoint continuation requires its exact checked-out Git commit')
    require(compatible_tree(head) == COMPATIBLE_TREE, 'Checkpoint producer and consumer build inputs differ')


def expected_head(origin, ordinal, head, manifest_id, manifest_sha):
    if origin != RUN or head == HEAD:
        return head
    require((ordinal, manifest_id, manifest_sha) == (1, MANIFEST, MANIFEST_SHA),
            'Only the retained S1 manifest may cross this producer revision')
    verify_checkout(head)
    return HEAD


def verify_manifest(record):
    # The descriptor carries the parsed object. Its canonical bytes must still
    # represent the original downloaded document on the ordinary compiler VM.
    canonical = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')
    require(hashlib.sha256(canonical).hexdigest() == MANIFEST_SHA and
            record['parts'] == [{'id': PART, 'name': f'r209-{RUN}-a1-s01-p00', 'bytes': SIZE, 'sha256': SHA}]
            and record['sha256'] == SHA and record['identity'] == IDENTITY and record['producer_sha'] == HEAD,
            'Retained S1 descriptor or archive identity differs from the original manifest')
