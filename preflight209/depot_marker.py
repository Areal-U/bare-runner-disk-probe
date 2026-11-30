"""Recover the original depot_tools self-update sentinel for the recorded S1 inputs."""
from datetime import datetime
from hashlib import sha256
import os
import stat


S1_INPUTS = '78c35dfe401c2178049d6a712a90a9b008e9221f136e8ec2a18dbdfbd2b78c5b'
HOOK = 'update_depot_tools_toggle.py'
HOOK_SHA = '6797d3ed046e32efbd48e044347dce7703559b76b4adaca1c874f69ff83c1c23'
PREFIX = b'Disabled by /work/chromium/src/third_party/depot_tools/update_depot_tools_toggle.py at '
S1_BYTES = PREFIX + b'2026-11-29 23:20:50.210293\n'
S1_SHA = '48a93530cf5bafaa927ffd42d29fad2bef544192130e0813847dedc374526072'


def restore_s1_marker(source_root, inputs_sha):
    if inputs_sha != S1_INPUTS:
        return
    directory = source_root / 'third_party/depot_tools'
    hook = directory / HOOK
    if (directory.resolve(strict=True) != directory or not stat.S_ISREG(hook.lstat().st_mode)
            or sha256(hook.read_bytes()).hexdigest() != HOOK_SHA or sha256(S1_BYTES).hexdigest() != S1_SHA):
        raise ValueError('Original depot_tools disable hook or recorded marker identity differs')
    # The pinned hook creates a regular file containing its own absolute path
    # and local wall clock. All other source files still go through restore().
    target = directory / '.disable_auto_update'
    with open(target, 'r+b', opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as marker:
        info = os.fstat(marker.fileno())
        if (info.st_mode != (stat.S_IFREG | 0o644) or info.st_nlink != 1
                or not 0 < info.st_size <= len(S1_BYTES)):
            raise ValueError('Invalid depot_tools disable marker type, mode, links or size')
        raw = marker.read(len(S1_BYTES) + 1)
        if raw == S1_BYTES:
            return
        if not raw.startswith(PREFIX) or not raw.endswith(b'\n'):
            raise ValueError('Unexpected depot_tools disable marker')
        stamp = datetime.fromisoformat(raw[len(PREFIX):-1].decode('ascii'))
        if (stamp.tzinfo is not None or raw != PREFIX + str(stamp).encode('ascii') + b'\n'
                or abs(stamp.timestamp() - info.st_mtime_ns / 1e9) > 2):
            raise ValueError('Disable marker does not match the pinned hook and its creation time')
        marker.seek(0)
        marker.write(S1_BYTES)
        marker.truncate()
