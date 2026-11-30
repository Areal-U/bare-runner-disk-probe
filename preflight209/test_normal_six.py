import hashlib
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock, patch

import normal_six as six


class SixReceiptTests(unittest.TestCase):
    name = 'linux-libc-dev_5.15.0-203.213_i386.deb'
    path = 'pool/main/l/linux/' + name
    link = six.LAUNCHPAD + name
    api_link = six.API + '/+files/' + name
    object = six.LIBRARIAN + '123/' + name

    def test_identity_and_denied_route(self):
        item = {'package':'linux-libc-dev', 'url': self.link, 'source': 'launchpadlibrarian.net', 'route': 'binary'}
        probe = {'DENIED_PATH': self.path, 'SNAP': 'https://snapshot.ubuntu.com/ubuntu/20261112T093000Z/'}
        routes = list(six.routes(self.path, item, probe))
        self.assertIn(self.link, routes)
        self.assertIn(self.api_link, routes)
        self.assertTrue(all('snapshot.ubuntu.com' not in u for u in routes))
        with self.assertRaises(ValueError):
            list(six.routes(self.path, dict(item, source='elsewhere'), probe))

    def test_normal_redirects_and_both_hosts(self):
        read = Mock(side_effect=[(303, b'', self.api_link, None), (302, b'', self.object, None),
                                 (200, b'result', None, None)])
        self.assertEqual(six.receive_url(self.link, self.name, 6, threading.Event(), read),
                         (self.object, b'result'))

    def test_wrong_redirects(self):
        for target in [self.object.replace('https:', 'http:'), self.object + '?sig=secret', self.object + '#f',
                       self.object.replace('/123/', '/xyz/'), self.object.replace('/123/', '/123/../321/'),
                       self.object.replace('.net/', '.net:443/'), self.object.replace('.net/', '.net@test/'),
                       self.object + '.sig', 'https://example.invalid/' + self.name]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                six.receive_url(self.link, self.name, 6, threading.Event(),
                                Mock(return_value=(302, b'', target, None)))

    def test_pool_redirect_and_redirect_loop_rejected(self):
        for initial, target in [('https://archive.ubuntu.com/ubuntu/' + self.path, self.object),
                                (self.link, self.link), (self.object, self.api_link)]:
            with self.assertRaises(ValueError):
                six.receive_url(initial, self.name, 6, threading.Event(),
                                Mock(return_value=(303, b'', target, None)))

    def test_upstream_denial_and_temporary_failure(self):
        for status in (429, 403, 401):
            stop = threading.Event()
            with self.assertRaises(RuntimeError):
                six.receive_url(self.link, self.name, 10, stop, Mock(return_value=(status, b'', None, '90')))
            read = Mock()
            with self.assertRaises(RuntimeError):
                six.receive_url(self.link, self.name, 10, stop, read)
            read.assert_not_called()
        for fail in [Mock(side_effect=TimeoutError('timed out')), Mock(return_value=(503, b'', None, None))]:
            self.assertIsNone(six.receive_url(self.link, self.name, 6, threading.Event(), fail))

    def test_long_librarian_retry_and_candidate_id(self):
        from contextlib import redirect_stdout
        from io import StringIO
        read = Mock(side_effect=[(303, b'', self.object, None), TimeoutError('wait'), (200, b'good', None, None)])
        with patch.object(six.time, 'sleep') as pause, redirect_stdout(StringIO()) as logs:
            ret = six.receive_url(self.link, self.name, 4, threading.Event(), read)
        self.assertEqual(ret, (self.object, b'good'))
        self.assertEqual([call.args[0] for call in read.call_args_list], [self.link, self.object, self.object])
        self.assertIn('candidate Librarian ID 123 (payload not yet verified)', logs.getvalue())
        pause.assert_called_once_with(3)

    def test_read_timeout_and_exhaustion(self):
        snapshot = ('https://snapshot.ubuntu.com/ubuntu/20261112T093000Z/pool/main/r/ruby3.0/'
                    'ruby3.0_3.0.2-7ubuntu2.13_amd64.deb')
        for url, expected in [(snapshot, 90), (self.object, 90), (self.link, 20)]:
            with patch.object(six.http.client, 'HTTPSConnection') as client:
                client.return_value.getresponse.return_value.status = 404
                six.get(url, 6)
                self.assertEqual(client.call_args.kwargs['timeout'], expected)
        exhausted = set()
        read = Mock(side_effect=[TimeoutError(), (503, b'', None, None)])
        with patch.object(six.time, 'sleep'):
            for _ in range(2):
                self.assertIsNone(six.receive_url(self.object, self.name, 6, threading.Event(), read, exhausted))
        self.assertEqual(read.call_count, 2)
        denial = Mock(return_value=(429, b'', None, '120'))
        with self.assertRaises(RuntimeError):
            six.receive_url(self.object, self.name, 6, threading.Event(), denial)
        denial.assert_called_once()

    def test_primary_publication_build_links(self):
        import json
        item = dict(package='linux-libc-dev', version='5.15.0-203.213', arch='i386', bytes=1408846)
        primary = 'https://api.launchpad.net/devel/ubuntu/+source/linux/5.15.0-203.213/+build/42'
        for build, expected in [(primary, ['https://launchpad.net/ubuntu/+source/linux/5.15.0-203.213/'
                                           '+build/42/+files/' + self.name]),
                                (primary.replace('/ubuntu/+source/', '/~team/+archive/'), []),
                                (primary + '?anything', [])]:
            row = dict(archive_link=six.API, binary_package_name=item['package'],
                       binary_package_version=item['version'],
                       distro_arch_series_link='https://api.launchpad.net/devel/ubuntu/jammy/i386',
                       self_link=six.API + '/+binarypub/76', build_link=build)
            receipt = json.dumps({'entries': [row]}).encode()
            read = Mock(side_effect=[(200, receipt, None, None), (404, b'', None, None), (200, b'[]', None, None)])
            self.assertEqual(list(six.published_files(item, self.name, threading.Event(), read)), expected)

    def test_store_exact_archive_only(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / 'build' / 'DEBIAN'
            pkg.mkdir(parents=True)
            pkg.joinpath('control').write_text('Package: probe\nVersion: 1\nArchitecture: all\n'
                                               'Maintainer: Test <test@example.invalid>\nDescription: test\n')
            example = root / 'fixture.deb'
            subprocess.run(['dpkg-deb', '-b', str(pkg.parent), str(example)], check=True, capture_output=True)
            data = example.read_bytes()
            item = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                        package='probe', version='1', arch='all')
            for bad, payload in [(dict(item, bytes=len(data) + 1), data), (item, data[:-1] + b'x'),
                                 (dict(item, arch='i386'), data), (dict(item, version='2'), data)]:
                with self.assertRaises(ValueError):
                    six.store_payload(root, 'probe_1_all.deb', bad, payload)
                self.assertFalse((root / 'probe_1_all.deb').exists())
            six.store_payload(root, 'probe_1_all.deb', item, data)
            self.assertEqual((root / 'probe_1_all.deb').read_bytes(), data)


if __name__ == '__main__':
    unittest.main()
