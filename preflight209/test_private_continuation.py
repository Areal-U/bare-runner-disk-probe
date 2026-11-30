"""Regression tests for physical-job receipt provenance and the one permitted S1 migration."""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

# The bridge selects the product and a staging path at module import.
with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir(), BARE_GENERATION='2.0.9'):
    import campaign
    import private_receipt as receipt
    import s1_209_parent as parent

NOW = 1800000000
NEW_RUN = 123456789
VERIFIER_JOB = 123456790


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def manifest_bytes():
    # These content-addressed fields already appear in the fixed source/receipt contract.
    part = dict(bytes=parent.SIZE, id=parent.PART, name=f'r209-{parent.RUN}-a1-s01-p00',
                sha256=parent.SHA)
    data = dict(attempt=1, bytes=parent.SIZE, format='tar.zst', identity=parent.IDENTITY,
                key=f'bare-personal-209-{parent.RUN}-1-checkpoint-s1', next_has_headroom=True,
                ordinal=1, parent_identity=parent.GENESIS, parent_sha=parent.GENESIS,
                parts=[part], producer_sha=parent.HEAD, proof_sha=parent.IDENTITY,
                run=parent.RUN, schema='bare-personal-209-checkpoint-v1', sha256=parent.SHA)
    return receipt.encode(data).encode()


class TestReceipt(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = self.enterContext(patch.dict(os.environ))
        self.head = subprocess.check_output(['git','rev-parse','HEAD'], cwd=parent.ROOT, text=True).strip()
        self.event = self.directory / 'event.json'
        self.outputs = self.directory / 'job-outputs'
        self.env.update(GITHUB_EVENT_PATH=str(self.event), GITHUB_OUTPUT=str(self.outputs),
                        GITHUB_RUN_ID=str(NEW_RUN), GITHUB_REPOSITORY=campaign.n.b.REPO,
                        GITHUB_ACTOR='Areal-U', GITHUB_RUN_ATTEMPT='1', GITHUB_SHA=self.head,
                        GITHUB_EVENT_NAME='workflow_dispatch', RUNNER_TEMP=str(self.directory))
        self.mode('build-apk')
        self.enterContext(patch.object(receipt.time,'time',return_value=NOW))
        self.enterContext(patch.object(receipt.time,'sleep'))
        self.enterContext(patch.object(campaign.n,'R209',True))
        self.api = Mock(API='api.github.com',BASE='/repos/'+campaign.n.b.REPO)
        self.api.anonymous_status.return_value = None  # Pinned client classified a 404 without Location.
        self.raw_manifest = manifest_bytes()
        self.assertEqual(hashlib.sha256(self.raw_manifest).hexdigest(), parent.MANIFEST_SHA)
        self.assertEqual(len(self.raw_manifest), 818)
        self.api.download.side_effect = self.download
        rows = [dict(id=aid,name=name,size=size,digest='sha256:'+digest,state='uploaded',
                     created_at=stamp(NOW-5000),updated_at=stamp(NOW-5000),
                     browser_download_url=f'https://github.com/{campaign.n.b.REPO}/releases/download/test/{name}')
                for aid,name,size,digest in receipt.ASSETS]
        self.release = dict(draft=True,published_at=None,id=452114666,author={'id':292261483},
                            created_at=stamp(NOW-5000),updated_at=stamp(NOW-1000),target_commitish='main',
                            name='fixture',tag_name='test',html_url='https://github.com',url='fixture',assets=rows)
        self.api.draft.return_value = self.release
        self.api.asset_info.side_effect = self.asset_info
        self.enterContext(patch.object(campaign.n.b,'auth_api',return_value=self.api))
        self.producer = dict(id=VERIFIER_JOB, head_sha=self.head, name=receipt.JOB, run_id=NEW_RUN,
                             run_attempt=1, status='in_progress', conclusion=None, started_at=stamp(NOW-10))
        self.api.metadata.return_value = {'total_count':1,'jobs':[self.producer]}
        origin = dict(id=parent.RUN,status='completed',conclusion='failure',head_sha=parent.HEAD,
                      repository={'id':1450926240},head_repository={'id':1450926240},
                      head_branch='bare-coexist-v2.0.9',run_attempt=1,path=receipt.WORKFLOW,
                      event='workflow_dispatch')
        self.enterContext(patch.object(campaign.n.b,'api_json',return_value=origin))

    def mode(self, mode):
        ref = receipt.REFS[mode]
        self.env.update(GITHUB_REF=ref,GITHUB_WORKFLOW_REF=f'{campaign.n.b.REPO}/{receipt.WORKFLOW}@{ref}',
                        R209_MODE=mode,R209_RESUME=json.dumps(parent.SELECTOR))
        self.event.write_text(json.dumps(dict(inputs=dict(mode=mode,resume=self.env['R209_RESUME']),
                                             repository={'id':1450926240}, sender={'id':292261483})))

    def asset_info(self, release, name, size, digest, aid):
        row, = [r for r in release['assets'] if r['name'] == name]
        if (row['id'],row['size'],row['digest']) != (aid,size,'sha256:'+digest):
            raise ValueError('immutable asset metadata mismatch')
        return row

    def download(self, aid, size, digest, destination):
        if aid == parent.MANIFEST:
            self.assertEqual((size,digest), (len(self.raw_manifest),parent.MANIFEST_SHA))
            destination.write(self.raw_manifest)
        else:
            # The transport boundary stands in for the authenticated full archive GET.
            self.assertEqual((aid,size,digest,destination), (parent.PART,parent.SIZE,parent.SHA,None))

    def issue(self):
        self.env['GITHUB_JOB'] = 'checkpoint-privacy'
        actual = receipt.produce(self.api)
        self.producer.update(status='completed',conclusion='success',completed_at=stamp(NOW))
        self.assertEqual(len(actual['nonredirecting_404']),4)
        self.assertEqual(self.api.anonymous_status.call_count,4)
        self.env['GITHUB_JOB'] = 'admit'
        return actual

    def consume(self, doc):
        self.env['R209_CHECKPOINT_RECEIPT'] = receipt.encode(doc)
        campaign.start()

    def test_two_job_production_route(self):
        self.consume(self.issue())
        self.assertIn('ordinal=2\n', self.outputs.read_text())
        self.assertIn('manifest='+str(parent.MANIFEST), self.outputs.read_text())
        self.assertEqual(self.api.anonymous_status.call_count,4)

    def test_trial_uses_same_consumer_but_cannot_donate_its_receipt(self):
        self.mode('verify-checkpoint')
        doc = self.issue()
        self.consume(doc)
        self.mode('build-apk')
        with self.assertRaises(ValueError):
            self.consume(doc)

    def test_reject_wrong_provenance_or_missing_observation(self):
        good = self.issue()
        for field,value in (('run',NEW_RUN+1),('head','0'*40),('attempt',2),
                            ('producer_head','0'*40),('workflow','another.yml'),
                            ('origin',dict(parent.SELECTOR,manifest_id=99))):
            bad = copy.deepcopy(good)
            bad['context'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.consume(bad)
        for field,value in (('job',VERIFIER_JOB+1),('authenticated',[]),('snapshot','0'*64),
                            ('nonredirecting_404',{})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.consume(dict(good,**{field:value}))
        for endpoint in good['nonredirecting_404']:
            bad = copy.deepcopy(good)
            del bad['nonredirecting_404'][endpoint]
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                self.consume(bad)
        with patch.object(receipt.time,'time',return_value=NOW+receipt.FRESH+1), self.assertRaises(ValueError):
            self.consume(good)

    def test_reject_changes_after_producer(self):
        good = self.issue()
        for field,value in (('draft',False),('published_at',stamp(NOW)),('tag_name','new-alias')):
            with self.subTest(field=field), patch.dict(self.release,{field:value}), self.assertRaises(ValueError):
                self.consume(good)
        for row in self.release['assets']:
            for field,value in (('id',99),('updated_at',stamp(NOW)),('digest','sha256:'+('0'*64))):
                with self.subTest(aid=row['id'],field=field), patch.dict(row,{field:value}), self.assertRaises(ValueError):
                    self.consume(good)
        for field,value in (('status','in_progress'),('conclusion','failure'),('head_sha','0'*40)):
            with self.subTest(job=field), patch.dict(self.producer,{field:value}), self.assertRaises(ValueError):
                self.consume(good)

    def test_no_certificate_for_byte_mismatch_public_or_rate_limited(self):
        self.env['GITHUB_JOB'] = 'checkpoint-privacy'
        with patch.object(self.api,'download',side_effect=ValueError('bad full hash')), self.assertRaises(ValueError):
            receipt.produce(self.api)
        for index in range(4):
            self.api.anonymous_status.side_effect = [None]*index + [ValueError('public or redirected')]
            with self.subTest(index=index), self.assertRaises(ValueError):
                receipt.produce(self.api)
        self.api.anonymous_status.side_effect = [None,None,NOW+receipt.MAX_WAIT+1]
        with self.assertRaises(ValueError):
            receipt.produce(self.api)

    def test_wrong_selector_cannot_read_retained_parent(self):
        for field,value in (('ordinal',2),('manifest_id',99),('manifest_sha','a'*64)):
            bad = dict(parent.SELECTOR,**{field:value})
            with self.subTest(field=field), self.assertRaises(ValueError):
                parent.expected_head(parent.RUN,bad['ordinal'],'1'*40,bad['manifest_id'],bad['manifest_sha'])


class SourceTrial(unittest.TestCase):
    def test_diagnostic_compares_complete_ordered_inputs_without_mtime_or_shifts(self):
        import private_restore_trial as trial
        old = [['src', name, 'file', 420, 1, [1, '0'*64]] for name in ('a','b','d','e','f')]
        new = copy.deepcopy(old)
        new[0][4] += 1
        new[1][3] = 384
        new[2][1] = 'c'
        new[3][5] = [1, '1'*64]
        new[4][2], new[4][5] = 'symlink', ['literal', 'do-not-disclose-target']
        report = trial.differences(old, new)
        self.assertEqual(report['scanned'], {'saved':5,'current':5})
        self.assertEqual(report['differences'], {'mode':1,'extra':1,'missing':1,'value':1,'kind+value':1})
        self.assertNotIn('do-not-disclose-target', json.dumps(report))
        self.assertEqual([e['path'] for e in report['examples']], ['b','c','d','e','f'])
        self.assertEqual(trial.differences(old, copy.deepcopy(old))['differences'], {})
        many = [['src', f'{i:03}', 'file', 420, 1, [1, '0'*64]] for i in range(30)]
        self.assertEqual(len(trial.differences([], many)['examples']), 24)

    def test_real_plan_difference_summary_always_rejects_and_bounds_paths(self):
        import contextlib
        import io
        import segment
        old = segment.encode([[['a'],'cxx'],[['b'],'link']])
        segment.verify_frontier([[['a'],'cxx'],[['b'],'link']], old)
        for actual in ([], [[['b'],'copy'],[['x'],'sensitive string excluded from log']]):
            with contextlib.redirect_stdout(io.StringIO()) as log, self.assertRaises(ValueError):
                segment.verify_frontier(actual, old)
            report = json.loads(log.getvalue().split(' ',1)[1])
            self.assertEqual(report['missing']['count'], 1 if actual else 2)
            self.assertEqual(report['added']['count'], int(bool(actual)))
            self.assertEqual(report['changed']['count'], int(bool(actual)))
            self.assertNotIn('sensitive',log.getvalue())

    def test_full_plan_compares_content_count_and_graph(self):
        import private_restore_trial as trial
        with tempfile.TemporaryDirectory() as t:
            work = Path(t)
            plan = work / 'before.json'
            plan.write_text('[["output","rule"]]')
            (work / 'graph').write_text('current graph')
            proof = dict(plan=trial.digest(plan), remaining=1, graph='current graph', inputs='fixed inputs',
                         retained={'tree':{'entries':2}})
            with patch.object(trial,'trial_input',return_value=(Mock(WORK=work),proof,None)), patch.object(trial,'REMAINING',1):
                trial.check_prepared()
                with patch.dict(proof,remaining=2), self.assertRaises(ValueError):
                    trial.check_prepared()
                with patch.dict(proof,graph='wrong graph'), self.assertRaises(ValueError):
                    trial.check_prepared()
                plan.write_text('[["different output","rule"]]')
                with self.assertRaises(ValueError):
                    trial.check_prepared()


if __name__ == '__main__':
    unittest.main()
