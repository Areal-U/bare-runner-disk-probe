"""Check the physical packet-origin S5 and the known no-payload stop from S6."""
from datetime import datetime, timezone
import json
import os
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import s5_recovery210 as source


class Origin(unittest.TestCase):
    def setUp(self):
        self.api = Mock(BASE='repo')
        spec = json.loads(Path(source.__file__).with_name('s5-service210.json').read_bytes())
        self.jobs = [dict(id=i, name=n, conclusion=c, status='completed', run_id=source.RUN, run_attempt=1,
                          head_sha=source.HEAD) for i,n,c in spec['jobs']]
        self.jobs.extend(dict(self.jobs[0],id=100+i,conclusion='skipped') for i in range(43-len(self.jobs)))
        self.artifacts = [dict(id=i, name=n, size_in_bytes=b, digest=h, expires_at=t)
                          for i,n,b,h,t in spec['artifacts']]
        self.caches = {}
        self.api.metadata.side_effect = self.read
        self.now = datetime(2026,12,3,8,35,tzinfo=timezone.utc)
        self.draft = dict(assets=[dict(name=name) for _,name,_,_ in source.PARTS])

    def read(self, url):
        if '/jobs?' in url:
            return dict(jobs=self.jobs,total_count=len(self.jobs))
        if '/artifacts?' in url:
            return dict(artifacts=self.artifacts,total_count=len(self.artifacts))
        key = parse_qs(urlsplit(url).query)['key'][0]
        rows = self.caches.get(key,[])
        return dict(actions_caches=rows,total_count=len(rows))

    def test_s5_comes_from_packets_and_s6_contains_only_the_pinned_stop(self):
        source.check_jobs_artifacts(self.api,now=self.now)
        self.assertFalse(any(a['name'].endswith('s05-outcome') for a in self.artifacts))
        stop, = [a for a in self.artifacts if a['name'].endswith('s06-outcome')]
        self.assertEqual((stop['id'],stop['size_in_bytes']),(15699713292,536))
        for alternate in ({'id':42},{'size_in_bytes':1000},{'digest':'sha256:'+'f'*64}):
            with self.subTest(alternate=alternate), patch.dict(stop,alternate), self.assertRaises(ValueError):
                source.check_jobs_artifacts(self.api,now=self.now)
        self.artifacts.remove(stop)
        with self.assertRaises(ValueError):
            source.check_jobs_artifacts(self.api,now=self.now)
        source.check_jobs_artifacts(self.api,now=datetime(2026,12,5,tzinfo=timezone.utc))

    def test_later_job_cache_or_private_checkpoint_blocks_new_compute(self):
        cert, = [j for j in self.jobs if j['id'] == 144049680290]
        with patch.dict(cert,conclusion='failure'), self.assertRaises(ValueError):
            source.check_jobs_artifacts(self.api,now=self.now)
        prefix = f'r210-{source.RUN}-'
        row = dict(id=123, ref='refs/heads/bare-coexist-v2.0.10',
                   key=prefix + f'a1-s05-c{source.CLAIM}-'+ 'a'*64+'-receipt-00')
        self.caches[prefix] = [row]
        source.check_jobs_artifacts(self.api,now=self.now)
        with patch.dict(row,key=row['key'].replace('s05','s06')), self.assertRaises(ValueError):
            source.check_jobs_artifacts(self.api,now=self.now)
        for suffix in ['a1-s06-p00','a1-s07-manifest.json','a1-s06-apk.age']:
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                source.check_draft(dict(assets=[*self.draft['assets'],dict(name=prefix+suffix)]))

    def test_cold_or_old_s1_production_cannot_reach_admission(self):
        import campaign
        import reviewed_run210
        branch = 'refs/heads/bare-coexist-v2.0.10'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'event.json'
            env = dict(GITHUB_EVENT_PATH=str(path), GITHUB_REF=branch, GITHUB_REPOSITORY=reviewed_run210.REPO,
                       GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1', GITHUB_SHA='f'*40,
                       GITHUB_RUN_ID='17', GITHUB_ACTOR='Areal-U', BARE_GENERATION='2.0.10',
                       GITHUB_WORKFLOW_REF=f'{reviewed_run210.REPO}/{reviewed_run210.WORKFLOW}@{branch}')
            for raw in ('', json.dumps(source.cold.SELECTOR)):
                path.write_text(json.dumps(dict(inputs=dict(mode='build-apk',resume=raw,preflight_run_id='16'),
                    repository=dict(full_name=reviewed_run210.REPO,id=reviewed_run210.REPO_ID),
                    sender=dict(login='Areal-U',id=reviewed_run210.OWNER_ID))))
                with self.subTest(raw=raw), patch.dict(os.environ,env), patch.object(reviewed_run210,'verify_run') as get:
                    with self.assertRaises(ValueError):
                        reviewed_run210.main()
                    get.assert_not_called()
                    with patch.object(campaign.bridge,'auth_api') as api, self.assertRaises(ValueError):
                        campaign.start()
                    api.assert_not_called()

    def test_manifest_order_and_identity(self):
        import hashlib
        raw = source.encode(source.expected())
        self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),(source.MANIFEST_BYTES,source.MANIFEST_SHA))
        self.assertEqual([p['id'] for p in source.expected()['parts']],[825764980,825767621])
        self.assertEqual(sum(p['bytes'] for p in source.expected()['parts']),source.SIZE)


if __name__ == '__main__':
    unittest.main()
