"""Stage the six public Ubuntu packages held in this run's pinned, unpublished seed release."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preflight28' / 'transport'))
from prepare import recipe, stage_tools

TAG = 'untagged-2ca45b4d8d3d2e87fc17'
TITLE = 'Bare 2.0.9 — verified Ubuntu build dependencies (private staging)'
NAME = 'ubuntu-six-public-debs.zip'
SIZE = 12_539_618
SHA = 'ce58637ea2cf16d8a842bdc4f7b55f30f7a89a725cca204b67bb334cf77b0a7e'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def packages():
    # recipe() verifies the full source against the original build recipe's SHA.
    table = recipe('fetch_six.sh').split("<<'SIX_VERIFIED_RECEIPTS'\n", 1)[1].split('SIX_VERIFIED_RECEIPTS\n', 1)[0]
    rows = {Path(path).name: row for path, row in json.loads(table).items()}
    require(len(rows) == 6, 'Unexpected fixed Ubuntu package table')
    return rows


def identity(helper, release):
    rid = release['id']
    require(type(rid) is int and rid > 0 and rid != helper.RELEASE_ID
            and release['url'] == f'https://api.github.com{helper.BASE}/releases/{rid}'
            and release['html_url'] == f'https://github.com/{helper.REPO}/releases/tag/{TAG}'
            and release.get('tag_name') in (None, '', TAG) and release['name'] == TITLE
            and release['draft'] is True and release['published_at'] is None and helper.is_owner(release['author'])
            and len(release['assets']) == 1, 'Different, published or non-dedicated Ubuntu seed release')
    asset = helper.asset_info(release, NAME, SIZE, SHA)
    require(type(asset['id']) is int and helper.is_owner(asset['uploader']), 'Different Ubuntu seed asset or uploader')
    return rid, asset['id']


def find_seed(helper):
    permalink = f'https://github.com/{helper.REPO}/releases/tag/{TAG}'
    seen = set()
    matches = []
    for page in range(1, 41):
        rows = helper.metadata(f'{helper.BASE}/releases?per_page=5&page={page}')
        require(isinstance(rows, list) and len(rows) <= 5, 'Unexpected release listing')
        for release in rows:
            rid = release['id']
            require(type(rid) is int and rid > 0 and rid not in seen, 'Repeated or invalid release listing entry')
            seen.add(rid)
            if release.get('tag_name') == TAG or release['html_url'] == permalink:
                matches.append(identity(helper, release))
        if len(rows) < 5:
            require(len(matches) == 1, 'Missing or ambiguous package-only Ubuntu seed release')
            return matches[0]
    raise ValueError('Package-only Ubuntu seed release listing did not finish within the limit')


def unpack(raw, root):
    require(len(raw) == SIZE and hashlib.sha256(raw).hexdigest() == SHA, 'Ubuntu seed ZIP digest or size differs')
    rows = packages()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        require(len(members) == len(rows) and {m.filename for m in members} == set(rows),
                'Wrong, duplicate or missing Ubuntu seed members')
        files = {}
        for member in members:
            row = rows[member.filename]
            require(stat.S_IFMT(member.external_attr >> 16) == stat.S_IFREG and not member.is_dir()
                    and member.compress_type == zipfile.ZIP_STORED and member.flag_bits == 0
                    and member.file_size == member.compress_size == row['bytes'], 'Wrong Ubuntu seed ZIP header')
            data = archive.read(member)
            require(hashlib.sha256(data).hexdigest() == row['sha256'], 'Ubuntu seed contains different package bytes')
            files[member.filename] = data
    dest = root / 'fixed-six-payload'
    require(not os.path.lexists(dest), 'Unexpected existing fixed package staging path')
    with tempfile.TemporaryDirectory(prefix='ubuntu-seed-', dir=root) as temp:
        verified = Path(temp) / 'verified'
        verified.mkdir(mode=0o700)
        for name, data in files.items():
            (verified / name).write_bytes(data)
        verified.rename(dest)


def stage(helper, root):
    ids = find_seed(helper)
    rid, aid = ids
    path = f'{helper.BASE}/releases/{rid}'
    require(identity(helper, helper.metadata(path)) == ids, 'Seed identity changed before transfer')
    buf = io.BytesIO()
    helper.download(aid, SIZE, SHA, buf)
    require(identity(helper, helper.metadata(path)) == ids, 'Seed identity changed during transfer')
    unpack(buf.getvalue(), root)
    print(f'Verified package seed release {rid}, asset {aid}: {SIZE} B, SHA-256 {SHA}')


if __name__ == '__main__':
    os.umask(0o077)
    stage_tools()
    import transfer
    stage(transfer, Path(os.environ['RUNNER_TEMP']))
