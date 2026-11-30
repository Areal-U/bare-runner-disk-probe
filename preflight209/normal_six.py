"""Fetch or restore the six R26 Ubuntu binaries against their original signed pins."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
from tempfile import NamedTemporaryFile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import chain
from urllib.parse import urlencode, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'preflight28' / 'transport'))

LAUNCHPAD = 'https://launchpad.net/ubuntu/+archive/primary/+files/'
API = 'https://api.launchpad.net/devel/ubuntu/+archive/primary'
LIBRARIAN = 'https://launchpadlibrarian.net/'
STOP_HTTP = {401, 403, 429}
TEMPORARY_HTTP = {408, 500, 502, 503, 504}
UNAVAILABLE_HTTP = {404, 410}
SNAPSHOT_FIRST = {'libc6', 'libcpanel-json-xs-perl', 'libruby3.0'}  # Verified in run 46358806769.


def routes(path, item, probe):
    name = Path(path).name
    if item['url'] != LAUNCHPAD + name or item['source'] != 'launchpadlibrarian.net' or item['route'] != 'binary':
        raise ValueError('Unexpected fixed R26 source for ' + name)
    snapshot = probe['SNAP'] + path
    use_snapshot = path != probe['DENIED_PATH']
    if use_snapshot and item['package'] in SNAPSHOT_FIRST:
        yield snapshot
    yield item['url']
    # All six exact API +files links returned official numeric Librarian redirects on Nov 30.
    yield API + '/+files/' + name
    yield 'https://archive.ubuntu.com/ubuntu/' + path
    yield 'https://security.ubuntu.com/ubuntu/' + path
    if use_snapshot and item['package'] not in SNAPSHOT_FIRST:
        yield snapshot


def get(url, size):
    p = urlsplit(url)
    conn = http.client.HTTPSConnection(p.hostname, timeout=90 if long_payload(url) else 20)
    try:
        conn.request('GET', p.path + ('?' + p.query if p.query else ''), headers={'User-Agent': 'Bare-fixed-six-receipt/1.0'})
        response = conn.getresponse()
        data = response.read(size + 1) if response.status == 200 else b''
        return response.status, data, response.getheader('Location'), response.getheader('Retry-After')
    finally:
        conn.close()


def file_kind(url, name):
    if re.fullmatch(re.escape(LIBRARIAN) + r'[1-9][0-9]*/' + re.escape(name), url):
        return 'object'
    bases = r'https://(?:launchpad\.net/ubuntu|api\.launchpad\.net/devel/ubuntu)/'
    scopes = r'(?:\+archive/primary|(?:\+source/[a-z0-9.+-]+/[A-Za-z0-9.+~:-]+/)?\+build/[1-9][0-9]*)'
    if re.fullmatch(bases + scopes + r'/\+files/' + re.escape(name), url):
        return 'link'
    return None


def long_payload(url):
    # Both outstanding files timed out before the old 20-second deadline.
    return (url.startswith(LIBRARIAN) or
            url == 'https://snapshot.ubuntu.com/ubuntu/20261112T093000Z/pool/main/r/ruby3.0/'
                   'ruby3.0_3.0.2-7ubuntu2.13_amd64.deb')


def read_status(url, name, limit, stop, read):
    if stop.is_set():
        raise RuntimeError('Public package retrieval halted by upstream response')
    try:
        status, data, location, retry = read(url, limit)
    except (OSError, http.client.HTTPException) as exc:
        print(f'{name}: {urlsplit(url).hostname} {type(exc).__name__}', flush=True)
        return None, None, None
    print(f'{name}: {urlsplit(url).hostname} HTTP {status}', flush=True)
    if status in STOP_HTTP or (retry is not None and status != 200):
        stop.set()
        raise RuntimeError(f'{name}: stopped on HTTP {status}, retry-after {str(retry)[:80]!r}')
    return status, data, location


def receive_url(url, name, size, stop, read=get, exhausted=None):
    """The fixed pool URLs do not redirect. Launchpad links lead to one exact binary."""
    seen = set()
    if exhausted is None:
        exhausted = set()
    for _ in range(5):
        if url in seen:
            raise ValueError(f'{name}: redirect loop')
        seen.add(url)
        if url in exhausted:
            return None
        kind = file_kind(url, name)
        if kind == 'object':
            object_id = urlsplit(url).path.split('/')[1]
            print(f'{name}: candidate Librarian ID {object_id} (payload not yet verified)', flush=True)
        attempts = 2 if long_payload(url) else 1
        for attempt in range(1, attempts + 1):
            if attempts == 2:
                print(f'{name}: {urlsplit(url).hostname} attempt {attempt}/2, socket timeout 90 s', flush=True)
            status, data, location = read_status(url, name, size, stop, read)
            if status is not None and status not in TEMPORARY_HTTP:
                break
            if attempt < attempts:
                time.sleep(3)
        if status is None or status in TEMPORARY_HTTP or status in UNAVAILABLE_HTTP:
            exhausted.add(url)
            return None
        if status in {301, 302, 303, 307, 308}:
            target = urljoin(url, location) if location else ''
            if kind != 'link' or not file_kind(target, name):
                raise ValueError(f'{name}: unexpected redirect from {urlsplit(url).hostname}')
            url = target
            continue
        if status != 200 or kind == 'link':
            raise ValueError(f'{name}: unexpected HTTP {status} or source at {urlsplit(url).hostname}')
        return url, data
    raise ValueError(f'{name}: too many redirects')


def published_files(item, name, stop, read=get):
    """Read public file locations for this exact Ubuntu primary binary publication."""
    def document(url, limit):
        status, data, _ = read_status(url, name, limit, stop, read)
        if status != 200:
            return None
        if len(data) > limit:
            raise ValueError(f'{name}: oversized Launchpad metadata')
        return json.loads(data)

    arch = 'https://api.launchpad.net/devel/ubuntu/jammy/' + item['arch']
    params = {'ws.op': 'getPublishedBinaries', 'binary_name': item['package'], 'version': item['version'],
              'distro_arch_series': arch, 'exact_match': 'true', 'ws.size': '50'}
    page = document(API + '?' + urlencode(params), 2_000_000)
    if page is None:
        return
    if page.get('next_collection_link') or len(page['entries']) > 50:
        raise ValueError(f'{name}: ambiguous publication metadata')
    for row in page['entries']:
        if (row['archive_link'], row['binary_package_name'], row['binary_package_version'],
            row['distro_arch_series_link']) != (API, item['package'], item['version'], arch):
            raise ValueError(f'{name}: incorrect primary publication identity')
        ref = row['self_link']
        if not re.fullmatch(re.escape(API) + r'/\+binarypub/[1-9][0-9]*', ref):
            raise ValueError(f'{name}: invalid primary publication link')
        binary_id = ref.rsplit('/', 1)[1]
        detail = document(API + '?' + urlencode({'ws.op': 'getBinaryPackageDetails', 'binary_id': binary_id}), 500_000)
        if detail is not None:
            if (str(detail['id']), detail['binary_package_name'], detail['binary_package_version']) != (
                    binary_id, item['package'], item['version']):
                raise ValueError(f'{name}: conflicting publication details')
            for f in detail['files']:
                if f.get('filename') == name and f.get('size') == item['bytes'] and file_kind(f['url'], name):
                    yield f['url']
        links = document(ref + '?ws.op=binaryFileUrls', 200_000)
        for link in links or []:
            if isinstance(link, str) and file_kind(link, name):
                yield link
        # Launchpad also identifies the actual build on the matched publication.
        # Ignore PPAs and foreign API roots, even when a package is a copy from a PPA.
        build = row.get('build_link')
        if isinstance(build, str) and build.startswith('https://api.launchpad.net/devel/ubuntu/'):
            file_url = build.replace('https://api.launchpad.net/devel/', 'https://launchpad.net/', 1) + '/+files/' + name
            if '/+build/' in build and file_kind(file_url, name) == 'link':
                yield file_url


def store_payload(root, path, item, data):
    filename = Path(path).name
    if len(data) != item['bytes'] or hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError(filename + ': bytes differ from the signed receipt')
    with NamedTemporaryFile(dir=root, prefix='.package-', delete=False) as tmp:
        temp_path = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            control = subprocess.check_output(
                ['dpkg-deb', '--show', '--showformat=${Package}\t${Version}\t${Architecture}', str(temp_path)], text=True)
            if control.split('\t') != [item['package'], item['version'], item['arch']]:
                raise ValueError(filename + ': package control differs from signed receipt')
            temp_path.replace(root / filename)
        finally:
            temp_path.unlink(missing_ok=True)
    print(f"Verified {filename}: {len(data)} bytes, SHA-256 {item['sha256']}, control matched", flush=True)


def stage():
    from prepare import recipe, shell
    temp = Path(os.environ['RUNNER_TEMP'])
    # Reuse all of the digest-locked R26 receipt and signed-index code, replacing only the network replay.
    original = recipe('fetch_six.sh')
    replay = 'python3 -I "$RUNNER_TEMP/verified-six/receive_six.py" replay "$RUNNER_TEMP/verified-six"\n'
    if not original.endswith(replay) or original.count(replay) != 1:
        raise ValueError('Unknown upstream six-package recipe')
    shell(original[:-len(replay)])
    root = temp / 'verified-six'
    receipts = json.loads((root / 'receipts.json').read_bytes())
    probe = runpy.run_path(str(root / 'public_urls.py'))
    if set(receipts) != set(probe['F']) or len(receipts) != 6:
        raise ValueError('Incomplete fixed signed receipts')
    for path, (name, version, arch) in probe['F'].items():
        item = receipts[path]
        if [item['package'], item['version'], item['arch']] != [name, version, arch]:
            raise ValueError('Conflicting fixed receipt: ' + path)
    offline = os.environ.get('BARE_APT_OFFLINE') == '1'
    incoming = temp / 'bare-apt-packages' / '809' if offline else temp / 'fixed-six-payload'
    if offline and not incoming.is_dir():
        raise ValueError('Missing saved Chromium package transaction')
    if incoming.is_symlink():
        raise ValueError('Unexpected saved package directory link')
    reuse = incoming.exists()
    if reuse:
        names = {Path(p).name for p in receipts}
        actual_names = {p.name for p in incoming.iterdir()} if incoming.is_dir() else set()
        if (offline and not names <= actual_names) or (not offline and actual_names != names):
            raise ValueError('Saved package set differs from the six authorized objects')
    stop = threading.Event()
    def one(path):
        item = receipts[path]
        name = Path(path).name
        if reuse:
            source = incoming / name
            if source.is_symlink() or not source.is_file() or source.stat().st_size != item['bytes']:
                raise ValueError('Invalid saved package: ' + name)
            store_payload(root, path, item, source.read_bytes())
            return
        tried = set()
        exhausted = set()
        for url in chain(routes(path, item, probe), published_files(item, name, stop)):
            if url in tried:
                continue
            tried.add(url)
            result = receive_url(url, name, item['bytes'], stop, exhausted=exhausted)
            if result is not None:
                final_url, data = result
                store_payload(root, path, item, data)
                print(f'{name}: verified official source {final_url}', flush=True)
                return
        raise RuntimeError('All official routes unavailable for ' + name)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(one, sorted(receipts)))
    shell(recipe('install_six.sh'))


if __name__ == '__main__':
    stage()
