"""Round-trip a bounded set of public inputs from the actual cold GN preparation."""
import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

from checkpoint209 import digest, encode, require, valid_hex

LOCK_PATH = Path(__file__).with_name('upstream-lock.json')
MAX_BYTES = 4 * 1024 * 1024
STRING_BASE = 'chrome/android/java/res_chromium_base/values/'
SCHEMA = 'bare-personal-210-public-input-check-v1'


def fixed_files(lock):
    files = {
        'DEPS': ('DEPS', lock['source_files']['DEPS']),
        'VERSION': ('chrome/VERSION', lock['source_files']['chrome/VERSION']),
        'args.gn': ('out/Bare/args.gn', lock['personal_gn_sha256']),
        'AndroidManifest.xml': ('chrome/android/java/AndroidManifest.xml', lock['patched_manifest_sha256']),
    }
    for item in lock['label_files'].values():
        name = item['file']
        files[name] = (STRING_BASE + name, item['personal_sha256'])
    return files


def generation():
    head = os.environ['GITHUB_SHA']
    run = os.environ['GITHUB_RUN_ID']
    require(valid_hex(head, 40) and run.isascii() and run.isdecimal() and int(run) > 0,
            'Unexpected source-check identity')
    return dict(schema=SCHEMA, run=int(run), attempt=1, head=head, genesis=digest(LOCK_PATH))


def archive_inputs(root, dest, lock):
    tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, (path, fingerprint) in sorted(fixed_files(lock).items()):
            source = root / path
            require(source.is_file() and not source.is_symlink() and source.stat().st_size <= MAX_BYTES
                    and digest(source) == fingerprint, 'Prepared public input differs: ' + name)
            member = tarfile.TarInfo(name)
            member.size = source.stat().st_size
            member.mode = 0o644
            with source.open('rb') as stream:
                archive.addfile(member, stream)
    raw = tar_bytes.getvalue()
    require(len(raw) <= MAX_BYTES, 'Public input sample exceeds its limit')
    with dest.open('xb') as out:
        subprocess.run(['zstd', '-q', '-c'], input=raw, stdout=out, check=True, timeout=60)


def sample(folder):
    lock = json.loads(LOCK_PATH.read_bytes())
    require(Path.cwd() == Path('/work/chromium/src') and folder == Path('/exchange/slot209'),
            'The sample must follow the normal GN preparation')
    require(os.environ['R209_GENESIS'] == digest(LOCK_PATH), 'Different source lock')
    dest = folder / 'sample.tar.zst'
    archive_inputs(Path.cwd(), dest, lock)
    state = Path('out/Bare/.r209')
    before = json.loads((folder / 'before.json').read_bytes())
    receipt = dict(generation(), archive_sha256=digest(dest), archive_bytes=dest.stat().st_size,
                   inputs=int((folder / 'source-count').read_text()), input_manifest_sha256=digest(state / 'inputs.gz'),
                   git_heads_sha256=digest(state / 'git-heads.json'), frontier=len(before),
                   frontier_sha256=digest(folder / 'before.json'), graph=(folder / 'graph').read_text())
    require(receipt['inputs'] > 0 and receipt['frontier'] > 0 and valid_hex(receipt['graph']), 'Empty source or target plan')
    (folder / 'receipt.json').write_bytes(encode(receipt))


def readback(folder, expected_sha):
    from campaign import dispatch
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    require(dispatch(os.environ, event) == 'verify-inputs', 'Public input receipt is confined to the reviewed preflight branch')
    document = folder / 'receipt.json'
    require(valid_hex(expected_sha) and document.is_file() and not document.is_symlink()
            and document.stat().st_size <= 4096 and digest(document) == expected_sha,
            'The producer receipt differs')
    receipt = json.loads(document.read_bytes())
    require(all(receipt.get(k) == value for k, value in generation().items())
            and all(valid_hex(receipt[k]) for k in ('input_manifest_sha256', 'git_heads_sha256', 'frontier_sha256', 'graph'))
            and all(type(receipt[k]) is int and receipt[k] > 0 for k in ('inputs', 'frontier')),
            'Different run, source or cold target plan')
    files = fixed_files(json.loads(LOCK_PATH.read_bytes()))
    archive = folder / 'sample.tar.zst'
    require(archive.is_file() and not archive.is_symlink() and 0 < archive.stat().st_size <= MAX_BYTES
            and archive.stat().st_size == receipt['archive_bytes'] and digest(archive) == receipt['archive_sha256'],
            'Provider sample differs from the producer')
    with subprocess.Popen(['zstd', '-q', '-d', '-c', '--', str(archive)], stdout=subprocess.PIPE) as z:
        raw = z.stdout.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            z.kill()
        z.stdout.close()
        require(z.wait() == 0 and len(raw) <= MAX_BYTES, 'Oversized or invalid sample')
    with tempfile.TemporaryDirectory() as fresh, tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
        seen = set()
        for member in tar:
            require(member.name in files and member.name not in seen and member.isreg()
                    and not member.pax_headers and member.mode == 0o644 and 0 < member.size <= MAX_BYTES,
                    'Unexpected sample member or mode')
            target = Path(fresh) / member.name
            with tar.extractfile(member) as source:
                target.write_bytes(source.read())
            target.chmod(member.mode)
            require(target.stat().st_size == member.size and digest(target) == files[member.name][1],
                    'Restored input differs from the release lock')
            seen.add(member.name)
    require(seen == files.keys(), 'Incomplete public input sample')
    print('R210_INPUT_SAMPLE_VERIFIED', json.dumps(dict(receipt, restored_files=len(seen)), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('sample', 'readback'))
    parser.add_argument('directory', type=Path)
    parser.add_argument('--receipt-sha', default=os.environ.get('R210_RECEIPT_SHA', ''))
    args = parser.parse_args()
    if args.operation == 'sample':
        sample(args.directory)
    else:
        readback(args.directory, args.receipt_sha)
