"""Verify a saved official .deb against this runner's actual signed APT plan, then stage it."""
import hashlib
from pathlib import Path
import shutil
import subprocess


def acquire_saved(args):
    path, (name, version, arch, size, digest), dest = args
    source = Path('/exchange/apt-packages') / Path(path).name
    if source.is_symlink() or not source.is_file() or source.stat().st_size != size:
        raise ValueError('Missing or invalid saved Ubuntu package: ' + path)
    # Check the copy that APT will consume, including the control of the exact bytes.
    shutil.copyfile(source, dest)
    with dest.open('rb') as handle:
        actual = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            actual.update(chunk)
    if dest.stat().st_size != size or actual.hexdigest() != digest:
        raise ValueError('Wrong saved Ubuntu package bytes: ' + path)
    control = subprocess.check_output(['dpkg-deb', '--show', '--showformat=${Package}\t${Version}\t${Architecture}', str(dest)], text=True)
    if control.split('\t') != [name, version, arch]:
        raise ValueError('Wrong saved Ubuntu package control: ' + path)
