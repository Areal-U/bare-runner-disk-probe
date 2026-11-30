"""Restore the saved Ubuntu APT indexes, using the exact snapshot ZIP read by the producer."""
from pathlib import Path
import hashlib
import os
import shutil
import stat
import sys
import tempfile
import zipfile

SOURCE = 'Bare-Personal-2.0.9-Ubuntu-indexes-20261112T093000Z.zip'
SIZE = 107_405_739
SHA = 'cdb42ca95ea1337a4cc2f29b8ee9cbabf34438e0af86c9a9756de8d7281d2c8f'
PREFIX = 'snapshot.ubuntu.com_ubuntu_20261112T093000Z_dists_'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def expected_members():
    names = set()
    for suite in ('jammy', 'jammy-backports', 'jammy-security', 'jammy-updates'):
        names.add(f'{PREFIX}{suite}_InRelease')
        for component in ('main', 'restricted', 'universe', 'multiverse'):
            if suite == 'jammy-backports' and component in ('restricted', 'multiverse'):
                continue  # Zero-byte signed records do not have an APT lists file.
            for arch in ('amd64', 'i386'):
                names.add(f'{PREFIX}{suite}_{component}_binary-{arch}_Packages.lz4')
    return names


def unpack(source, dest):
    require(source.is_file() and not source.is_symlink() and source.stat().st_size == SIZE, 'Unexpected Ubuntu index ZIP size')
    digest = hashlib.sha256()
    with source.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    require(digest.hexdigest() == SHA, 'Different fixed Ubuntu index ZIP')
    require(not os.path.lexists(dest), 'Existing Ubuntu index destination')
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='index-') as work, zipfile.ZipFile(source) as bundle:
        members = bundle.infolist()
        require(len(members) == 32 and {m.filename for m in members} == expected_members(), 'Incomplete or extra Ubuntu indexes')
        for m in members:
            require(m.compress_type == zipfile.ZIP_STORED and m.file_size == m.compress_size and 0 < m.file_size < SIZE
                    and stat.S_IFMT(m.external_attr >> 16) == stat.S_IFREG and m.flag_bits == 0, 'Unexpected index ZIP entry')
        verified = Path(work) / 'verified'
        verified.mkdir()
        for m in members:
            with bundle.open(m) as src, (verified / m.filename).open('xb') as dst:
                shutil.copyfileobj(src, dst)
        verified.rename(dest)



if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) == 4 and sys.argv[1] == 'unpack':
        unpack(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit('Expected unpack ZIP NEW_DIRECTORY')
