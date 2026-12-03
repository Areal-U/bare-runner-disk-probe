"""Fixed S5 manifest, physical producer and all six anonymous routes."""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())
import s5_recovery210 as pin
import recovery210_receipt as r


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class S5Receipt(unittest.TestCase):
    def setUp(self):
        self.now = pin.RETRY_AT + 120
        self.enterContext(patch.object(r.time, 'time', side_effect=lambda: self.now))
        self.enterContext(patch.object(r.time, 'monotonic', side_effect=lambda: self.now))
        self.enterContext(patch.object(r.time, 'sleep', side_effect=self.advance))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.event = root/'event.json'
        self.write_event(pin.SELECTOR)
        self.env = dict(GITHUB_EVENT_PATH=str(self.event), GITHUB_JOB='checkpoint-privacy', GITHUB_RUN_ID='55',
                        GITHUB_SHA='a'*40, GITHUB_REF=pin.REVIEW_REF)
        self.env.update(GITHUB_WORKFLOW_REF=f'{r.normal.b.REPO}/{r.campaign.WORKFLOW}@{pin.REVIEW_REF}',
                        GITHUB_REPOSITORY=r.normal.b.REPO, GITHUB_ACTOR='Areal-U', BARE_GENERATION='2.0.10',
                        GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1')
        self.compatible = self.enterContext(patch.object(pin, 'compatible_checkout'))
        self.origin = self.enterContext(patch.object(pin, 'verify_origin'))
        self.api = Mock(API='api.github.com', BASE='/repos/'+r.normal.b.REPO)
        self.rows = [dict(id=aid, name=name, state='uploaded', size=size, digest='sha256:'+digest,
                          created_at=stamp(self.now-300), updated_at=stamp(self.now-300),
                          browser_download_url=f'https://github.com/{r.normal.b.REPO}/releases/download/test/{name}')
                     for aid, name, size, digest in r.assets()]
        self.release = dict(id=r.normal.b.RELEASE, draft=True, published_at=None, created_at=stamp(self.now-1000),
                            target_commitish='main', tag_name=None, html_url='test', url='test', name='test',
                            author={'id':292261483}, assets=self.rows)
        self.release['assets'] = [*self.rows, dict(self.rows[0], id=pin.CLAIM, name='original-claim.json')]
        self.api.draft.return_value=self.release
        self.api.asset_info.side_effect=self.asset
        self.api.download.side_effect=self.download
        self.probed = []
        self.api.anonymous_status.side_effect=self.anonymous
        self.step = dict(name=pin.STEP, status='in_progress', conclusion=None, started_at=stamp(self.now-180))
        self.job = dict(id=47, name=pin.JOB, run_id=55, run_attempt=1, head_sha=self.env['GITHUB_SHA'],
                        status='in_progress', conclusion=None, started_at=stamp(self.now-200), steps=[self.step])
        self.api.metadata.return_value={'total_count':1,'jobs':[self.job]}

    def write_event(self, selector, mode='verify-checkpoint'):
        self.event.write_text(json.dumps(dict(repository=dict(id=1450926240, full_name=r.normal.b.REPO),
            sender=dict(id=292261483, login='Areal-U'), inputs=dict(mode=mode, owner_alias_sha='4'*64,
            resume=json.dumps(selector)))))

    def advance(self, seconds):
        self.now += seconds

    def asset(self, release, name, size, digest, aid):
        row, = [row for row in release['assets'] if row['id']==aid and row['name']==name]
        self.assertEqual((row['size'], row['digest'], row['state']), (size, 'sha256:'+digest, 'uploaded'))
        return row

    def download(self, aid, size, digest, dest):
        if aid == pin.MANIFEST:
            raw = r.encode(r.expected())
            self.assertEqual((size, digest), (len(raw), hashlib.sha256(raw).hexdigest()))
            dest.write(raw)
        else:
            # Exact per-part boundaries are checked by the pinned downloader.
            # The hash check receives a bounded pair in these unit tests.
            index, = [i for i, part in enumerate(pin.PARTS) if part[0] == aid]
            self.assertEqual((size, digest),pin.PARTS[index][2:])
            dest.write([b'first ', b'second'][index])

    def anonymous(self, host, path, label):
        self.probed.append((self.now, path, label))
        return None

    def produce(self):
        actual = r.verify_archive
        def small_archive(api):
            fixture = (b'first ',b'second')
            with patch.object(pin,'SIZE',sum(map(len,fixture))), patch.object(pin,'SHA',hashlib.sha256(b''.join(fixture)).hexdigest()), \
                    patch.object(pin,'PARTS',tuple((row[0],row[1],len(data),hashlib.sha256(data).hexdigest())
                                                   for row,data in zip(pin.PARTS,fixture))):
                return actual(api)
        with patch.object(r,'verify_archive',side_effect=small_archive):
            return r.produce(self.api, env=self.env)

    def finish(self):
        self.env['GITHUB_JOB']='admit'
        for row in (self.step,self.job):
            row.update(status='completed',conclusion='success',completed_at=stamp(self.now))

    def accept(self, proof):
        return r.accept(self.api,r.encode(proof).decode(),env=self.env)

    def test_physical_receipt_uses_two_ordered_part_reads_and_six_routes(self):
        proof=self.produce()
        self.finish()
        self.assertEqual(self.accept(proof), r.expected())
        self.assertEqual(len(self.probed),6)
        self.assertEqual(len({(path,label) for _,path,label in self.probed}),6)
        self.assertEqual([args.args[0] for args in self.api.download.call_args_list if args.args[0] != pin.MANIFEST],
                         [row[0] for row in pin.PARTS])
        self.origin.assert_called_once_with(self.api,self.release)
        self.compatible.assert_called_once_with(self.env['GITHUB_SHA'])

    def test_review_cannot_donate_receipt_to_the_production_dispatch(self):
        proof=self.produce()
        self.finish()
        self.write_event(pin.SELECTOR, 'build-apk')
        ref=r.campaign.REFS['build-apk']
        self.env.update(GITHUB_REF=ref, GITHUB_WORKFLOW_REF=f'{r.normal.b.REPO}/{r.campaign.WORKFLOW}@{ref}')
        with self.assertRaisesRegex(ValueError, 'different verifier'):
            self.accept(proof)

    def test_missing_foreign_expired_or_ambiguous_evidence_fails_closed(self):
        proof=self.produce()
        self.finish()
        for field, value in [('job',48),('snapshot','0'*64),('authenticated',[]),
                             ('context',dict(proof['context'],mode='build-apk'))]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.accept(proof|{field:value})
        for key in proof['nonredirecting_404']:
            copy_proof=copy.deepcopy(proof)
            del copy_proof['nonredirecting_404'][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.accept(copy_proof)
        with patch.dict(self.rows[0],updated_at=stamp(self.now-5)), self.assertRaises(ValueError):
            self.accept(proof)
        with patch.dict(self.release, assets=self.rows), self.assertRaises(ValueError):
            self.accept(proof)
        with patch.dict(self.step, conclusion='skipped'), self.assertRaises(ValueError):
            self.accept(proof)
        self.advance(r.FRESH+1)
        with self.assertRaises(ValueError):
            self.accept(proof)

    def test_original_and_renewed_retry_clocks_are_observed(self):
        self.now=pin.RETRY_AT-15
        attempts=[]
        def quota(host, path, label):
            if label=='api':
                attempts.append(int(self.now))
                if len(attempts)==1:
                    return int(self.now+75)
            return self.anonymous(host,path,label)
        self.api.anonymous_status.side_effect=quota
        proof=self.produce()
        self.assertEqual(attempts[:2], [pin.RETRY_AT,pin.RETRY_AT+75])
        self.assertGreaterEqual(min(t for t,_,_ in self.probed),pin.RETRY_AT)
        self.assertEqual(len(proof['nonredirecting_404']),6)
        self.finish()
        self.accept(proof)

    def test_provider_reset_after_job_or_bad_authenticated_part_cannot_yield_a_receipt(self):
        def blocked(host, path, label):
            self.probed.append((self.now, path, label))
            return int(self.now+2*3600) if label == 'api' else None
        self.api.anonymous_status.side_effect = blocked
        with self.assertRaises(ValueError):
            self.produce()
        self.assertEqual([route for _,_,route in self.probed], ['direct','direct','direct','api'])
        self.probed.clear()
        def corrupt_part(aid, size, digest, dest):
            if aid == pin.PARTS[1][0]:
                raise ValueError('Retrieved asset bytes differ')
            self.download(aid,size,digest,dest)
        self.api.download.side_effect = corrupt_part
        with self.assertRaisesRegex(ValueError, 'Retrieved asset bytes differ'):
            self.produce()
        self.assertEqual(self.probed, [])

    def test_selector_later_generation_public_or_unconfirmed_bytes_are_rejected(self):
        self.write_event(dict(pin.SELECTOR,manifest_id=1))
        with self.assertRaises(ValueError):
            self.produce()
        self.api.metadata.assert_not_called()
        self.write_event(pin.SELECTOR)
        with patch.dict(self.release, draft=False), self.assertRaises(ValueError):
            self.produce()
        with patch.dict(self.release, html_url='https://github.com/example/releases/tag/other'), self.assertRaises(ValueError):
            self.produce()
        with patch.dict(self.release, assets=[*self.rows, dict(self.rows[0],id=42,name=f'r210-{pin.RUN}-a1-s06-manifest.json')]), self.assertRaises(ValueError):
            self.produce()
        with patch.object(self.api,'download',side_effect=ValueError('different bytes')), self.assertRaises(ValueError):
            self.produce()
        self.api.anonymous_status.side_effect=ValueError('public redirect')
        with self.assertRaises(ValueError):
            self.produce()


if __name__ == '__main__':
    unittest.main()
