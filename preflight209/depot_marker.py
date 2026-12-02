"""Make the verified depot_tools disable hook output deterministic across fresh runners."""
from datetime import datetime
from hashlib import sha256
import os
import stat


HOOK = 'update_depot_tools_toggle.py'
HOOK_SHA = '6797d3ed046e32efbd48e044347dce7703559b76b4adaca1c874f69ff83c1c23'
PREFIX = b'Disabled by /work/chromium/src/third_party/depot_tools/update_depot_tools_toggle.py at '
CANONICAL = PREFIX + b'2000-01-01 00:00:00\n'


def normalize(source_root):
    directory = source_root / 'third_party/depot_tools'
    hook = directory / HOOK
    if (directory.resolve(strict=True) != directory or not stat.S_ISREG(hook.lstat().st_mode)
            or sha256(hook.read_bytes()).hexdigest() != HOOK_SHA):
        raise ValueError('Pinned depot_tools disable hook differs')
    # The pinned hook creates a regular file containing its own absolute path
    # and local wall clock. All other source files still go through restore().
    target = directory / '.disable_auto_update'
    with open(target, 'r+b', opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as marker:
        info = os.fstat(marker.fileno())
        if (info.st_mode != (stat.S_IFREG | 0o644) or info.st_nlink != 1
                or not 0 < info.st_size <= len(PREFIX) + 27):
            raise ValueError('Invalid depot_tools disable marker type, mode, links or size')
        raw = marker.read(info.st_size + 1)
        if raw == CANONICAL:
            return
        if not raw.startswith(PREFIX) or not raw.endswith(b'\n'):
            raise ValueError('Unexpected depot_tools disable marker')
        stamp = datetime.fromisoformat(raw[len(PREFIX):-1].decode('ascii'))
        if (stamp.tzinfo is not None or raw != PREFIX + str(stamp).encode('ascii') + b'\n'
                or abs(stamp.timestamp() - info.st_mtime_ns / 1e9) > 2):
            raise ValueError('Disable marker does not match the pinned hook and its creation time')
        marker.seek(0)
        marker.write(CANONICAL)
        marker.truncate()
