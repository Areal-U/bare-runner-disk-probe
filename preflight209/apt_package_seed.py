"""Unpack exactly the reviewed 95+809 Ubuntu package transaction, grouped for each APT process."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import zipfile

SOURCE = 'ubuntu-jammy-904-verified.zip'
SIZE = 377_031_548
SHA = '372acc7052ca1fe4056404f8111fe80422fbfe089ae833e0639ad79367d813f7'
MANIFEST_SIZE = 164_028
MANIFEST_SHA = 'c657eb920bbe434dd460eaa68b91f1a59d4139ffeb658b8bd867f3a2e8e3fed7'
BOOTSTRAP_SHA = '8f61bd514fc81c0f5abce29fb31cb4d308b41f9148b41bd407973af0f5615f1c'
CHROMIUM_SHA = '4266f54068174e20b14474e93ecf74d4be6c957864467be5403ec396189580a8'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def signed_members(raw):
    require(len(raw) == MANIFEST_SIZE and hashlib.sha256(raw).hexdigest() == MANIFEST_SHA, 'Changed package manifest')
    manifest = json.loads(raw)
    require(set(manifest) == {'schema', 'bootstrap', 'chromium'} and manifest['schema'] == 'bare-ubuntu-debs-95-809-v1',
            'Wrong package manifest schema')
    bootstrap, chromium = manifest['bootstrap'], manifest['chromium']
    digest95 = hashlib.sha256()
    for path, fields in sorted(bootstrap.items()):
        digest95.update(('\t'.join([path, *map(str, fields)]) + '\n').encode('ascii'))
    digest809 = hashlib.sha256(json.dumps(chromium, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
    require(len(bootstrap) == 95 and digest95.hexdigest() == BOOTSTRAP_SHA and len(chromium) == 809 and digest809 == CHROMIUM_SHA,
            'Wrong bootstrap or Chromium package transaction')
    members = {}
    for group, table in (('95', bootstrap), ('809', chromium)):
        for path, (package, version, architecture, size, sha) in table.items():
            name = Path(path).name
            require(re.fullmatch(r'[A-Za-z0-9.+~_:-]+\.deb', name) and name not in members,
                    'Ambiguous Ubuntu package filename')
            members[name] = (group, size, sha)
    return members


def unpack(source, dest):
    require(source.is_file() and not source.is_symlink() and source.stat().st_size == SIZE, 'Unexpected package ZIP size')
    require(not os.path.lexists(dest), 'Existing Ubuntu package destination')
    digest = hashlib.sha256()
    with source.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    require(digest.hexdigest() == SHA, 'Different fixed Ubuntu package ZIP')
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='packages-') as temp, zipfile.ZipFile(source) as bundle:
        infos = bundle.infolist()
        require(len(infos) == 905 and all(m.compress_type == zipfile.ZIP_STORED and m.file_size == m.compress_size
                and stat.S_IFMT(m.external_attr >> 16) == stat.S_IFREG and m.flag_bits == 0 for m in infos),
                'Wrong package ZIP members or types')
        require(bundle.getinfo('manifest.json').file_size == MANIFEST_SIZE, 'Unexpected package manifest size')
        rows = signed_members(bundle.read('manifest.json'))
        require({m.filename for m in infos} == set(rows) | {'manifest.json'}, 'Missing or extra Ubuntu package member')
        verified = Path(temp) / 'verified'
        verified.mkdir()
        for group in ('95', '809'):
            (verified / group).mkdir()
        for name, (group, size, want) in rows.items():
            require(bundle.getinfo(name).file_size == size, 'Wrong Ubuntu package size: ' + name)
            path = verified / group / name
            actual = hashlib.sha256()
            with bundle.open(name) as src, path.open('xb') as dst:
                for block in iter(lambda: src.read(1024 * 1024), b''):
                    actual.update(block)
                    dst.write(block)
            require(actual.hexdigest() == want, 'Wrong signed Ubuntu package bytes: ' + name)
            path.chmod(0o644)  # Only the upstream public .debs enter the uncredentialled builder.
        for folder in (verified / '95', verified / '809'):
            folder.chmod(0o755)
        verified.rename(dest)


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) == 4 and sys.argv[1] == 'unpack':
        unpack(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit('Expected unpack ZIP NEW_DIRECTORY')
