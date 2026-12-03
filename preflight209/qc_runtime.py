"""Exercise the terminal reader on the pinned CRX before recompiling from S5."""
import argparse
import json
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from owner_apk import check_bundled_ubo, check_zip_alignment, collector, require


def check(sdk, crx):
    require(crx.is_file() and not crx.is_symlink() and 0 < crx.stat().st_size <= 16 * 1024**2,
            'Missing or oversized prepared uBO input')
    commands = {
        'aapt2': [str(sdk / 'aapt2'), 'version'],
        'apksigner': ['java', '-jar', str(sdk / 'lib/apksigner.jar'), 'version'],
        'age': ['age', '--version'],
    }
    versions = {name: subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, timeout=15).strip()
                for name, cmd in commands.items()}
    with tempfile.TemporaryDirectory() as stage:
        sample = Path(stage) / 'public-crx.zip'
        with ZipFile(sample, 'x', ZIP_DEFLATED, compresslevel=1) as archive:
            archive.write(crx, 'assets/bare/ublock_origin.crx')
        with ZipFile(sample) as archive:
            check_bundled_ubo(archive)
        check_zip_alignment(sample, sdk)
    print('R210_QC_RUNTIME', json.dumps(dict(python=sys.executable, version=platform.python_version(),
                                            sdk=str(sdk.resolve()), tools=versions,
                                            ubo_sha256=collector.UBO_SHA), sort_keys=True), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sdk', type=Path)
    parser.add_argument('crx', type=Path)
    args = parser.parse_args()
    check(args.sdk, args.crx)
