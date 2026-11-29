import hashlib
import io
import os
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())

import rescue_outcome_zip as rescue

REAL_PUT = rescue.normal.put


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Draft:
    BASE = '/repos/Areal-U/bare-runner-disk-probe'
    def __init__(self):
        self.parts = []
        self.data = {}
        self.private = True
        self.put_count = 0

    def draft(self, rid):
        if not self.private or rid != 452114666:
            raise ValueError('Not the approved private Draft')
        return {'assets': list(self.parts[:30])}

    def metadata(self, path):
        page = int(path.split('page=')[-1])
        assert path == f'{self.BASE}/releases/452114666/assets?per_page=100&page={page}'
        return self.parts[(page - 1) * 100:page * 100]

    def asset_info(self, rel, name, size, sha, aid):
        row, = [a for a in rel['assets'] if a['name'] == name]
        assert (row['id'], row['size'], row['digest']) == (aid, size, 'sha256:' + sha)
        return row

    def put(self, suffix, stream, offset, size, sha, *, origin_prefix):
        assert origin_prefix == rescue.PREFIX
        stream.seek(offset)
        data = stream.read(size)
        assert len(data) == size and digest(data) == sha
        idx = len(self.parts) + 101
        row = {'size': size, 'digest': 'sha256:' + sha, 'name': origin_prefix + '-' + suffix,
               'id': idx, 'state': 'uploaded'}
        self.data[idx] = data
        self.parts.append(row)
        self.put_count += 1
        return row

    def download(self, aid, size, sha, dest):
        data = self.data[aid]
        if len(data) != size or digest(data) != sha:
            raise ValueError('Draft download changed')
        dest.write(data)


class Rescue(unittest.TestCase):
    def setUp(self):
        self.raw = b'A0B1C2D3E4F5G6'
        self.draft = Draft()
        self.source = self.raw
        self.dir = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.multiple(rescue, CHUNK=3, BLOCK=2, TOTAL=len(self.raw), DIGEST=digest(self.raw)))
        self.origin = self.enterContext(patch.object(rescue, 'download_origin', side_effect=self.copy))
        self.enterContext(patch.object(rescue.normal, 'put', side_effect=self.draft.put))
        self.visibility = self.enterContext(patch.object(rescue.normal, 'visibility', return_value=(True, {})))

    def copy(self, api, path):
        path.write_bytes(self.source)

    def save(self):
        rescue.preserve(self.draft, Path(self.dir))

    def readback(self):
        rescue.verify(self.draft)

    def test_exact_and_independent_repeat_after_expiry(self):
        self.save()
        self.assertEqual(self.draft.put_count, 5)
        self.readback()
        self.origin.side_effect = AssertionError('Source must not be needed once all parts exist')
        self.save()
        self.readback()
        self.assertEqual(self.draft.put_count, 5)

    def test_partial_retry_and_conflicting_preexisting_part(self):
        self.save()
        del self.draft.parts[2]
        self.draft.parts[-1]['digest'] = 'sha256:' + 'f' * 64
        with self.assertRaisesRegex(ValueError, 'Existing private part differs'):
            self.save()
        self.assertEqual(self.draft.put_count, 5)
        del self.draft.parts[-1]
        self.save()
        self.assertEqual(self.draft.put_count, 7)

    def test_source_damage_must_precede_any_write(self):
        for src in (self.raw[:-1], self.raw + b'x', self.raw[::-1]):
            self.source = src
            with self.assertRaises(ValueError):
                self.save()
            self.assertEqual(self.draft.put_count, 0)

    def test_wrong_destination_and_duplicate_part(self):
        self.draft.private = False
        with self.assertRaises(ValueError):
            self.save()
        self.origin.assert_not_called()
        self.draft.private = True
        self.save()
        self.draft.parts.append(dict(self.draft.parts[1], id=999, name=self.draft.parts[1]['name']+'-retry1'))
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.readback()

    def test_independent_wrong_whole_with_consistent_part_receipt(self):
        self.save()
        row = self.draft.parts[-1]
        self.draft.data[row['id']] = b'XY'
        row['digest'] = 'sha256:' + digest(b'XY')
        with self.assertRaisesRegex(ValueError, 'Reassembled'):
            self.readback()

    def test_incomplete_namespace_and_anonymous_access(self):
        self.save()
        self.visibility.return_value = (False, {})
        with self.assertRaisesRegex(ValueError, 'privacy'):
            self.readback()
        extra = dict(self.draft.parts[0], name=rescue.PREFIX + '-other')
        self.draft.parts.append(extra)
        with self.assertRaisesRegex(ValueError, 'Unexpected member'):
            self.readback()
        self.draft.parts = self.draft.parts[:-2]
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.readback()

    def test_conflicting_existing_last_page_is_seen_before_any_write(self):
        self.draft.parts.extend(dict(id=i, name=f'history-{i}', state='uploaded', size=1,
                                     digest='sha256:' + digest(b'x')) for i in range(1000, 1101))
        self.draft.put('p04', io.BytesIO(b'XY'), 0, 2, digest(b'XY'), origin_prefix=rescue.PREFIX)
        with self.assertRaisesRegex(ValueError, 'Existing private part differs'):
            self.save()
        self.assertEqual(self.draft.put_count, 1)
        # Same service ID on different pages cannot form a complete inventory.
        self.draft.parts[-1]['id'] = self.draft.parts[0]['id']
        with self.assertRaisesRegex(ValueError, 'Inconsistent'):
            self.save()

    def test_original_put_streams_and_reconciles_lost_ack(self):
        from test_normal import LocalDraft
        draft = LocalDraft()
        with patch.object(rescue.normal, 'put', REAL_PUT), patch.object(rescue.bridge, 'auth_api', return_value=draft):
            rescue.preserve(draft, Path(self.dir))
            self.assertFalse(draft.lost)
            self.assertEqual(len(draft.assets), 5)
            rescue.verify(draft)
            self.assertEqual(b''.join(draft.data[a['id']] for a in draft.assets), self.raw)

    def test_source_binding_and_expiration(self):
        origin = dict(id=rescue.RUN, head_sha=rescue.HEAD, head_branch='bare-coexist-v2.0.9',
                      repository_id=rescue.REPO_ID, head_repository_id=rescue.REPO_ID)
        row = dict(id=rescue.ARTIFACT, name=rescue.NAME, size_in_bytes=rescue.TOTAL,
                   digest='sha256:' + rescue.DIGEST, expired=False, expires_at='2026-11-29T21:03:25Z',
                   workflow_run=origin)
        now = datetime(2026, 11, 29, 4, tzinfo=timezone.utc)
        rescue.check_source(row, now)
        for wrong in (dict(id=1), dict(size_in_bytes=0), dict(expired=True),
                      dict(digest='sha256:' + '0'*64), dict(expires_at='2026-11-29T04:00:00Z'),
                      dict(workflow_run=dict(origin, head_sha='0'*40)),
                      dict(workflow_run=dict(origin, repository_id=1))):
            with self.subTest(fields=list(wrong)), self.assertRaises(ValueError):
                rescue.check_source(dict(row, **wrong), now)


if __name__ == '__main__':
    unittest.main()
