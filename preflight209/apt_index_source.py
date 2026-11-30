"""Read the single owner-held APT index seed into a fresh standard runner."""
from pathlib import Path
import os
import stat
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preflight28/transport'))
from prepare import stage_tools

TAG = 'untagged-5b5616eb040e35ec20b7'
TITLE = 'Bare 2.0.9 — verified Ubuntu package indexes (private staging)'
NAME = 'Bare-Personal-2.0.9-Ubuntu-indexes-20261112T093000Z.zip'
SIZE = 107_405_739
SHA = 'cdb42ca95ea1337a4cc2f29b8ee9cbabf34438e0af86c9a9756de8d7281d2c8f'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def identity(helper, row):
    rid = row['id']
    require(type(rid) is int and rid > 0 and rid != helper.RELEASE_ID and
            row['url'] == f'https://api.github.com{helper.BASE}/releases/{rid}' and
            row['html_url'] == f'https://github.com/{helper.REPO}/releases/tag/{TAG}' and
            row.get('tag_name') in (None, '', TAG) and row['name'] == TITLE and
            row['draft'] is True and row['published_at'] is None and helper.is_owner(row['author']) and
            len(row['assets']) == 1, 'Unexpected Ubuntu index seed release')
    item = helper.asset_info(row, NAME, SIZE, SHA)
    require(type(item['id']) is int and helper.is_owner(item['uploader']), 'Unexpected index asset or uploader')
    return rid, item['id']


def locate(helper):
    permalink = f'https://github.com/{helper.REPO}/releases/tag/{TAG}'
    seen = set()
    found = []
    for page in range(1, 41):
        rows = helper.metadata(f'{helper.BASE}/releases?per_page=5&page={page}')
        require(isinstance(rows, list) and len(rows) <= 5, 'Malformed Ubuntu seed release listing')
        for row in rows:
            rid = row['id']
            require(type(rid) is int and rid > 0 and rid not in seen, 'Repeated or invalid release ID')
            seen.add(rid)
            if row.get('tag_name') == TAG or row['html_url'] == permalink:
                found.append(identity(helper, row))
        if len(rows) < 5:
            require(len(found) == 1, 'Expected one dedicated Ubuntu index seed release')
            return found[0]
    raise ValueError('Incomplete Ubuntu index seed release listing')


def verify_zip(path, helper):
    # This exact ZIP was separately verified with the Ubuntu archive signing key.
    require(path.stat().st_size == SIZE and helper.sha256_file(path) == SHA, 'Wrong Ubuntu index seed bytes')
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(len(entries) == len({e.filename for e in entries}) == 32 and all(
            Path(e.filename).name == e.filename and stat.S_ISREG(e.external_attr >> 16) and
            e.compress_type == zipfile.ZIP_STORED and not e.flag_bits and e.file_size > 0
            for e in entries), 'Unexpected Ubuntu index member')
        require(archive.testzip() is None, 'Corrupt Ubuntu index member')


def receive(helper, runner_temp):
    rid, aid = locate(helper)
    url = f'{helper.BASE}/releases/{rid}'
    require(identity(helper, helper.metadata(url)) == (rid, aid), 'Seed changed before download')
    target = runner_temp / 'verified-apt-index-zip'
    require(not os.path.lexists(target), 'Pre-existing index staging path')
    with tempfile.TemporaryDirectory(dir=runner_temp) as temporary:
        work = Path(temporary) / 'checked'
        work.mkdir()
        package = work / NAME
        with package.open('xb') as stream:
            helper.download(aid, SIZE, SHA, stream)
        require(identity(helper, helper.metadata(url)) == (rid, aid), 'Seed changed during download')
        verify_zip(package, helper)
        work.rename(target)
    print(f'R209_UBUNTU_INDEX_SEED release={rid} asset={aid} bytes={SIZE} sha256={SHA}')


if __name__ == '__main__':
    os.umask(0o077)
    stage_tools()
    import transfer
    receive(transfer, Path(os.environ['RUNNER_TEMP']))
