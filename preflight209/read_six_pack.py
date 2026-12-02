"""Select the six fixed packages from the verified 809-package Ubuntu input."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

RECEIPTS_SHA = '0e07cf7378adb98e54164297bbfee7ed4e884b3d1a62ceef8e8b572bbe703fb3'


def read_receipts(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != RECEIPTS_SHA:
        raise ValueError('Changed signed six-package receipts')
    rows = {Path(key).name: value for key, value in json.loads(raw).items()}
    if len(rows) != 6:
        raise ValueError('Expected six distinct signed package names')
    return rows


def stage_packages(source, target, rows):
    if not source.is_dir() or source.is_symlink():
        raise ValueError('Missing verified 809-package input')
    for name, receipt in sorted(rows.items()):
        package = source / name
        info = package.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size != receipt['bytes']:
            raise ValueError('Wrong signed package size or file type: ' + name)
        with package.open('rb') as handle:
            actual = hashlib.file_digest(handle, 'sha256').hexdigest()
        if actual != receipt['sha256']:
            raise ValueError('Wrong signed package bytes: ' + name)
        control = subprocess.check_output(
            ['dpkg-deb', '--show', '--showformat=${Package}\\t${Version}\\t${Architecture}', str(package)],
            text=True, env={'PATH': os.defpath, 'LC_ALL': 'C'})
        if control.split('\t') != [receipt['package'], receipt['version'], receipt['arch']]:
            raise ValueError('Wrong signed package control: ' + name)
        os.link(package, target / name)
    print('Verified six signed package receipts from the fixed Ubuntu transaction', flush=True)
