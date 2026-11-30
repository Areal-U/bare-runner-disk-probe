"""Restore a pinned, finite GitHub Artifact containing only the six public Ubuntu packages."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from urllib.parse import urlsplit
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'preflight28' / 'transport'))
from prepare import recipe

REPOSITORY = 'Areal-U/bare-runner-disk-probe'
REPOSITORY_ID = 1450926240
OWNER_ID = 292261483
NAME = 'ubuntu-six-public-debs'
WORKFLOW = '.github/workflows/bare-209-six-packages.yml'
BRANCH = 'bare-209-six-packages-20261130'
RECEIPTS_SHA = '0e07cf7378adb98e54164297bbfee7ed4e884b3d1a62ceef8e8b572bbe703fb3'
# The step has four minutes to validate and restore the pack on the current runner.
STEP_SECONDS = 240


def require(check, reason):
    if not check:
        raise ValueError(reason)


def locked_packages():
    data = recipe('fetch_six.sh').split("<<'SIX_VERIFIED_RECEIPTS'\n", 1)[1].split('SIX_VERIFIED_RECEIPTS\n', 1)[0]
    require(hashlib.sha256(data.encode()).hexdigest() == RECEIPTS_SHA, 'Signed six-package receipts changed')
    rows = {Path(path).name: row for path, row in json.loads(data).items()}
    require(len(rows) == 6, 'Expected six distinct package names')
    return rows


def timestamp(text):
    require(isinstance(text, str) and text.endswith('Z'), 'Missing UTC expiry')
    return datetime.fromisoformat(text[:-1] + '+00:00').timestamp()


def check_pin(pin):
    require(isinstance(pin, dict) and set(pin) == {'run', 'head', 'id', 'size', 'sha256', 'expires_at'},
            'Missing or unknown fields in fixed six-package pin')
    require(all(type(pin[key]) is int and pin[key] > 0 for key in ('run', 'id', 'size')) and
            pin['size'] <= 24 * 1024 * 1024 and re.fullmatch('[0-9a-f]{40}', pin['head']) and
            re.fullmatch('[0-9a-f]{64}', pin['sha256']), 'Malformed fixed six-package pin')
    return timestamp(pin['expires_at'])


def verify_producer(pin, run, artifact):
    require(run['id'] == pin['run'] and run['run_attempt'] == 1 and run['event'] == 'push' and
            run['head_branch'] == BRANCH and run['head_sha'] == pin['head'] and run['path'] == WORKFLOW and run['status'] == 'completed' and
            run['conclusion'] == 'success' and run['repository']['id'] == run['head_repository']['id'] == REPOSITORY_ID
            and run['actor']['id'] == OWNER_ID, 'Wrong six-package producer run')
    origin = artifact['workflow_run']
    require(artifact['id'] == pin['id'] and artifact['name'] == NAME and
            artifact['size_in_bytes'] == pin['size'] and artifact['digest'] == 'sha256:' + pin['sha256'] and
            timestamp(artifact['expires_at']) == timestamp(pin['expires_at']) and artifact['expired'] is False and
            origin['id'] == pin['run'] and origin['head_branch'] == BRANCH and origin['head_sha'] == pin['head'] and
            origin['repository_id'] == origin['head_repository_id'] == REPOSITORY_ID,
            'Six-package Artifact identity, size, digest or expiry differs')


def gh(endpoint):
    return ['gh', 'api', '--hostname', 'github.com', '--method', 'GET', f'repos/{REPOSITORY}/actions/{endpoint}']


def metadata(endpoint):
    result = subprocess.run(gh(endpoint), capture_output=True, timeout=40)
    require(result.returncode == 0, 'Could not read six-package Artifact metadata')
    return json.loads(result.stdout)


def download(pin, dest, connect=http.client.HTTPSConnection):
    # Only the fixed first-party API receives the job credential. The signed
    # storage URL is consumed in memory without credentials or logging.
    host = 'api.github.com'
    request = f"/repos/{REPOSITORY}/actions/artifacts/{pin['id']}/zip"
    headers = {'User-Agent': 'Bare-pinned-ubuntu-package-receiver',
               'Authorization': 'Bearer ' + os.environ['GH_TOKEN']}
    for _ in range(4):
        conn = connect(host, timeout=45)
        try:
            conn.request('GET', request, headers=headers)
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                route = urlsplit(response.getheader('Location') or '')
                require(route.scheme == 'https' and route.hostname == route.netloc and
                        route.hostname.endswith(('.blob.core.windows.net', '.githubusercontent.com')) and
                        route.path.startswith('/') and not route.fragment, 'Unrecognized six-package storage redirect')
                host = route.hostname
                request = route.path + ('?' + route.query if route.query else '')
                headers = {'User-Agent': 'Bare-pinned-ubuntu-package-receiver'}
                continue
            require(response.status == 200, f'Six-package Artifact transfer HTTP {response.status}')
            data = response.read(pin['size'] + 1)
            require(len(data) == pin['size'] and hashlib.sha256(data).hexdigest() == pin['sha256'],
                    'Six-package ZIP bytes differ')
            dest.write_bytes(data)
            return
        finally:
            conn.close()
    raise ValueError('Too many six-package storage redirects')


def verify_and_unpack(archive, rows, dest):
    with zipfile.ZipFile(archive) as source:
        infos = source.infolist()
        require(len(infos) == len(rows) and {item.filename for item in infos} == set(rows),
                'Unexpected, missing or duplicate six-package ZIP members')
        for item in infos:
            row = rows[item.filename]
            require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG) and not item.is_dir() and
                    item.flag_bits & 1 == 0 and item.file_size == row['bytes'], 'Unexpected package ZIP header')
            data = source.read(item)
            require(len(data) == row['bytes'] and hashlib.sha256(data).hexdigest() == row['sha256'],
                    'Wrong fixed package bytes: ' + item.filename)
            path = dest / item.filename
            with path.open('xb') as out:
                out.write(data)
            for field, key in [('Package', 'package'), ('Version', 'version'), ('Architecture', 'arch')]:
                value = subprocess.check_output(['dpkg-deb', '-f', str(path), field],
                                                env={'PATH': os.defpath, 'LC_ALL': 'C'}, text=True).strip()
                require(value == row[key], 'Wrong fixed package control: ' + item.filename)


def restore(pin, runner_temp):
    expiry = check_pin(pin)
    target = runner_temp / 'fixed-six-payload'
    require(not os.path.lexists(target), 'Pre-existing six-package staging directory')
    if time.time() + STEP_SECONDS >= expiry:
        print('Fixed six-package Artifact at or near expiry; use the normal official acquisition')
        return
    verify_producer(pin, metadata(f"runs/{pin['run']}/attempts/1"), metadata(f"artifacts/{pin['id']}"))
    with tempfile.TemporaryDirectory(prefix='six-pack-', dir=runner_temp) as temporary:
        work = Path(temporary)
        archive = work / 'original.zip'
        download(pin, archive)
        dest = work / 'verified'
        dest.mkdir(mode=0o700)
        verify_and_unpack(archive, locked_packages(), dest)
        dest.rename(target)
    print(f"R209_VERIFIED_SIX_PACK run={pin['run']} artifact={pin['id']} bytes={pin['size']} sha256={pin['sha256']}")


if __name__ == '__main__':
    os.umask(0o077)
    restore(json.loads((HERE / 'six-pack-pin.json').read_bytes()), Path(os.environ['RUNNER_TEMP']))
