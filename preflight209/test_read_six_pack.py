import copy
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())
import read_six_pack as pack


class Response(io.BytesIO):
    def __init__(self, status, body=b'', location=None):
        super().__init__(body)
        self.status = status
        self.location = location

    def getheader(self, key):
        return self.location if key == 'Location' else None


class PackTest(unittest.TestCase):
    def setUp(self):
        self.pin = dict(run=77, head='a' * 40, id=89, size=13, sha256='b' * 64,
                        expires_at='2037-11-30T00:00:00Z')
        self.run = dict(id=77, run_attempt=1, event='push', head_branch=pack.BRANCH, head_sha=self.pin['head'], path=pack.WORKFLOW,
                        status='completed', conclusion='success', repository={'id': pack.REPOSITORY_ID},
                        head_repository={'id': pack.REPOSITORY_ID}, actor={'id': pack.OWNER_ID})
        self.artifact = dict(id=89, name=pack.NAME, size_in_bytes=13,
                             digest='sha256:' + self.pin['sha256'], expires_at=self.pin['expires_at'], expired=False,
                             workflow_run=dict(id=77, head_branch=pack.BRANCH, head_sha=self.pin['head'], repository_id=pack.REPOSITORY_ID,
                                               head_repository_id=pack.REPOSITORY_ID))

    def test_wrong_run_and_artifact(self):
        pack.check_pin(self.pin)
        pack.verify_producer(self.pin, self.run, self.artifact)
        for changes in ({'id':78}, {'head_branch':'wrong'}, {'head_sha':'0' * 40}, {'run_attempt':2}, {'conclusion':'failure'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                pack.verify_producer(self.pin, self.run | changes, self.artifact)
        for changes in ({'id':90}, {'digest':'sha256:' + 'c' * 64}, {'size_in_bytes':14}, {'expired':True},
                        {'workflow_run':self.artifact['workflow_run'] | {'head_repository_id':12}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                pack.verify_producer(self.pin, self.run, self.artifact | changes)

    def test_credential_stays_on_api_and_redirect_is_scoped(self):
        data = b'fixed package zip'
        pin = self.pin | dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())
        good = 'https://productionresultssa12.blob.core.windows.net/a?signature=unused'
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, GH_TOKEN='unused'):
            path = Path(tmp) / 'archive'
            for route, result in ((good, data), ('https://unrecognized.example/f', data), (good, data + b'!')):
                calls = []
                class Connection:
                    def __init__(self, host, timeout):
                        self.host = host
                    def request(self, method, target, headers):
                        calls.append((self.host, method, dict(headers)))
                    def getresponse(self):
                        return Response(302, location=route) if len(calls) == 1 else Response(200, body=result)
                    def close(self):
                        pass
                if route == good and result == data:
                    pack.download(pin, path, Connection)
                    self.assertEqual(path.read_bytes(), data)
                else:
                    with self.assertRaises(ValueError):
                        pack.download(pin, path, Connection)
                self.assertEqual(calls[0][0], 'api.github.com')
                self.assertIn('Authorization', calls[0][2])
                for _, method, headers in calls[1:]:
                    self.assertEqual(method, 'GET')
                    self.assertNotIn('Authorization', headers)

    def test_locked_six_and_expiry(self):
        rows = pack.locked_packages()
        self.assertEqual(len(rows), 6)
        self.assertEqual(sum(row['bytes'] for row in rows.values()), 12538686)
        with tempfile.TemporaryDirectory() as tmp, patch.object(pack, 'metadata') as get:
            root = Path(tmp)
            pack.restore(self.pin | {'expires_at':'2000-11-30T00:00:00Z'}, root)
            get.assert_not_called()
            self.assertFalse((root / 'fixed-six-payload').exists())
            (root / 'fixed-six-payload').mkdir()
            with self.assertRaisesRegex(ValueError, 'Pre-existing'):
                pack.restore(self.pin, root)

    def test_matching_package_and_archive_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            control = root / 'pkg' / 'DEBIAN' / 'control'
            control.parent.mkdir(parents=True)
            control.write_text('Package: tiny\nVersion: 1\nArchitecture: all\nMaintainer: test <test@example.test>\nDescription: fixture\n')
            tiny = root / 'tiny_1_all.deb'
            subprocess.run(['dpkg-deb', '--build', '--root-owner-group', str(control.parents[1]), str(tiny)],
                           check=True, stdout=subprocess.DEVNULL)
            data = tiny.read_bytes()
            rows = {tiny.name: dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                                    package='tiny', version='1', arch='all')}
            archive = root / 'test.zip'
            for case in ('match', 'missing', 'extra', 'duplicate', 'alias', 'link', 'data', 'size', 'control'):
                with self.subTest(case=case):
                    info = zipfile.ZipInfo('../' + tiny.name if case == 'alias' else tiny.name)
                    if case == 'link':
                        info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    with warnings.catch_warnings(), zipfile.ZipFile(archive, 'w') as z:
                        warnings.simplefilter('ignore', UserWarning)
                        if case != 'missing':
                            z.writestr(info, data + b'!' if case == 'size' else data)
                        if case in ('extra', 'duplicate'):
                            z.writestr(tiny.name if case == 'duplicate' else 'extra', data)
                    expected = copy.deepcopy(rows)
                    if case == 'data':
                        expected[tiny.name]['sha256'] = 'f' * 64
                    if case == 'control':
                        expected[tiny.name]['version'] = '2'
                    out = root / case
                    out.mkdir()
                    if case == 'match':
                        pack.verify_and_unpack(archive, expected, out)
                        self.assertEqual((out / tiny.name).read_bytes(), data)
                    else:
                        with self.assertRaises(ValueError):
                            pack.verify_and_unpack(archive, expected, out)


if __name__ == '__main__':
    unittest.main()
