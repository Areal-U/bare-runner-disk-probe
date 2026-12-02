"""Prepare the signed Ubuntu receipts and use their already verified transaction bytes."""
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'preflight28/transport')]
from prepare import recipe, shell
from read_six_pack import read_receipts, stage_packages


def stage():
    temp = Path(os.environ['RUNNER_TEMP'])
    original = recipe('fetch_six.sh')
    replay = 'python3 -I "$RUNNER_TEMP/verified-six/receive_six.py" replay "$RUNNER_TEMP/verified-six"\n'
    if not original.endswith(replay) or original.count(replay) != 1:
        raise ValueError('Unknown upstream six-package recipe')
    shell(original[:-len(replay)])
    target = temp / 'verified-six'
    stage_packages(temp / 'bare-apt-packages/809', target, read_receipts(target / 'receipts.json'))
    shell(recipe('install_six.sh'))


if __name__ == '__main__':
    stage()
