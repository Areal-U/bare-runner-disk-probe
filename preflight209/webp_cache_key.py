"""Use a filesystem-safe digest of the fixed cwebp version bytes in build cache names."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile

GENERATOR = 'build/android/gyp/prepare_resources.py'
ORIGINAL = '75e0eb042a79d5332ce63546e752e921045efea1df7ad6d3b36fd2dedc6ef470'
PERSONAL = '82297ece335db8d88db357f6b5bfd17916e5df975ff3f68499b3ee0cf1801569'


def apply(root):
    path = root / GENERATOR
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected a regular Chromium resource preparer')
    data = path.read_bytes()
    observed = hashlib.sha256(data).hexdigest()
    if observed == PERSONAL:
        return
    old = b"cwebp_version = subprocess.check_output([cwebp_binary, '-version']).rstrip()"
    new = b"cwebp_version = hashlib.sha256(subprocess.check_output([cwebp_binary, '-version']).rstrip()).hexdigest()"
    if observed != ORIGINAL or data.count(old) != 1:
        raise ValueError('Unrecognized resource preparer after the fixed Bare patch series')
    result = data.replace(old, new, 1)
    if hashlib.sha256(result).hexdigest() != PERSONAL:
        raise ValueError('Incorrect WebP cache-key transformation')
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(result)
            stream.flush()
            os.fchmod(stream.fileno(), path.stat().st_mode & 0o777)
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


if __name__ == '__main__':
    apply(Path(sys.argv[1]))
    print('R209_WEBP_CACHE_GENERATOR sha256=' + PERSONAL)
