"""Read the free eviction limit for this public repository at the point of use."""
from email.utils import parsedate_to_datetime
from email.parser import BytesHeaderParser
from html.parser import HTMLParser
import json
import re
import subprocess
import time

import bridge
import storage_admission as storage

PATH = '/' + storage.REPO + '/actions/caches'
URL = 'https://github.com' + PATH
MAX_BODY = 2 * 1024**2
META = {
    'octolytics-dimension-repository_id': str(storage.REPO_ID),
    'octolytics-dimension-repository_nwo': storage.REPO,
    'octolytics-dimension-repository_public': 'true',
    'octolytics-dimension-repository_is_fork': 'false',
}


def unique(pairs):
    result = dict(pairs)
    storage.require(len(result) == len(pairs), 'Duplicate provider field')
    return result


class LimitPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.head = False
        self.meta = {}
        self.app = self.closed = self.script = self.banner = False
        self.payloads = []
        self.banner_text = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if self.app and not self.payloads:
            storage.require(tag == 'script' and values.get('data-target') == 'react-app.embeddedData',
                            'Cache route data is not the original application child')
        if tag == 'head':
            self.head = True
        elif tag == 'meta' and self.head and values.get('name') in META:
            name = values['name']
            storage.require(name not in self.meta and len(values) == len(attrs), 'Ambiguous cache repository')
            self.meta[name] = values.get('content')
        elif tag == 'react-app':
            storage.require(not self.app and not self.closed and len(values) == len(attrs) and
                            values.get('app-name') == 'repo' and values.get('initial-path') == PATH
                            and values.get('data-ssr') == 'true', 'Wrong repository cache application')
            self.app = True
        elif tag == 'script' and self.app and values.get('data-target') == 'react-app.embeddedData':
            storage.require(len(values) == len(attrs) and values.get('type') == 'application/json' and
                            not self.payloads and not self.script, 'Ambiguous cache application data')
            self.payloads.append([])
            self.script = True
        elif tag == 'section' and self.app and values.get('id') == 'caches-usage-banner':
            storage.require(not self.banner_text and not self.banner and values.get('data-component') == 'Banner',
                            'Ambiguous cache limit banner')
            self.banner = True

    def handle_endtag(self, tag):
        storage.require(not self.app or self.payloads, 'Unexpected closing tag before cache route data')
        if tag == 'head':
            self.head = False
        elif tag == 'react-app':
            storage.require(self.app and not self.script and not self.banner, 'Incomplete cache application')
            self.app, self.closed = False, True
        elif tag == 'script':
            self.script = False
        elif tag == 'section':
            self.banner = False

    def handle_data(self, data):
        if self.script:
            self.payloads[0].append(data)
        elif self.banner:
            self.banner_text.append(data)

    def limit(self):
        storage.require(self.meta == META and self.closed and len(self.payloads) == 1, 'Incomplete cache repository view')
        data = json.loads(''.join(self.payloads[0]), object_pairs_hook=unique)
        route = data['payload']['actionsCachesRoute']
        storage.require(route['cachesPath'] == PATH, 'Foreign eviction policy route')
        value = storage.integer(route['usage']['cacheLimitGb'], 'repository cache limit')
        if self.banner_text:
            text = ''.join(self.banner_text)
            bounds = re.findall(r'(?: of |limit the total cache storage to )(\d+) GB\b', text)
            storage.require(bounds and set(bounds) == {str(value)}, 'Conflicting platform cache limits')
        return value


def read_page(deadline):
    # curl follows no redirects; do not pass private credentials, cookies or gh headers.
    # Enforce a wall-clock bound through DNS, TLS and the entire response body.
    duration = min(18, deadline - time.time())
    storage.require(duration >= 0.01, 'Expired repository cache policy deadline')
    proc = subprocess.run(['curl','-q','--silent','--show-error','--proto','=https','--max-redirs','0',
        '--suppress-connect-headers','--max-time',str(round(duration,3)),'--max-filesize',str(MAX_BODY),'--dump-header','-',
        '--header','Accept: text/html','--header','Accept-Encoding: identity','--header','Accept-Language: en',
        '--header','Cache-Control: no-cache, no-store','--user-agent','bare210-cache-policy/1', URL],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=duration + 0.1)
    return decode_page(proc.stdout, time.time())


def decode_page(raw, now):
    lines, sep, body = raw.partition(b'\r\n\r\n')
    first, _, rest = lines.partition(b'\r\n')
    storage.require(sep and re.fullmatch(rb'HTTP/(?:1\.[01]|2|3) 200(?: [^\r\n]*)?', first) and
                    len(lines) <= 65536 and 0 < len(body) <= MAX_BODY and body.rstrip().endswith(b'</html>'), 'Missing original GitHub cache page')
    headers = BytesHeaderParser().parsebytes(rest)
    for required in ('Content-Type','Date','Cache-Control'):
        storage.require(len(headers.get_all(required, [])) == 1,'Ambiguous cache response headers')
    lengths = headers.get_all('Content-Length', [])
    storage.require(not lengths or lengths == [str(len(body))], 'Incomplete GitHub cache response')
    storage.require(headers.get_content_type() == 'text/html' and headers.get('Content-Encoding','identity') == 'identity'
                    and headers.get_all('Age', []) in ([], ['0']), 'Stale or unexpected cache response')
    date = parsedate_to_datetime(headers['Date'])
    directives = {s.strip().lower() for s in headers['Cache-Control'].split(',')}
    storage.require(date is not None and date.tzinfo is not None and -10 <= now-date.timestamp() <= 60 and
                    ('no-store' in directives or 'no-cache' in directives or
                     {'max-age=0','must-revalidate'} <= directives), 'Unconfirmed cache policy freshness')
    page = LimitPage()
    page.feed(body.decode('utf-8'))
    page.close()
    return page.limit()


def service_limit(get, env, *, deadline=None):
    # For the public settings read, all three 2.0.10 callers use the same typed
    # GitHub client, including the lease that separately reads the private Draft.
    try:
        value = storage.integer(get(storage.BASE+'/actions/cache/storage-limit')['max_cache_size_gb'],'service cache limit')
    except bridge.ScopedHTTPError as exc:
        if exc.status != 402 or env.get('BARE_GENERATION') != '2.0.10':
            raise
        bound = min(time.time()+18, deadline) if deadline is not None else time.time()+18
        value = read_page(bound)
        storage.require(time.time() < bound, 'Expired repository cache policy observation')
        print(f'R209_CACHE_LIMIT portal_gib={value} rest_status=402',flush=True)
    storage.require(value <= 10, 'Service permits paid capacity beyond free capacity')
    return value
