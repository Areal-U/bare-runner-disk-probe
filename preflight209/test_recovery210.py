"""Cross-run binding must read the original artifacts and admit at most one new claim."""
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())
import campaign
import owner
import recovery210 as r
import recovery210_receipt as privacy
import retry210 as spent
import s5_recovery210 as s5
import s5_owner210 as origin
from test_owner import Service


class OriginService(Service):
    def __init__(self):
        super().__init__()
        self.origin = dict(self.run, id=r.RUN, head_sha=r.HEAD, status='completed', conclusion='failure',
                           updated_at='2026-11-28T10:58:59Z')
        self.run['created_at'] = '2026-11-29T02:00:00Z'
        self.latest = self.origin.copy()
        self.spent_run = dict(self.origin, id=spent.RUN, head_sha=spent.HEAD,created_at='2026-11-28T11:00:00Z',
                              updated_at='2026-11-28T17:00:00Z')
        self.spent_latest=self.spent_run.copy()
        self.spent_jobs = [dict(id=jid, name=name, conclusion=result, run_id=spent.RUN, run_attempt=1,
                                status='completed', head_sha=spent.HEAD) for jid,(name,result) in spent.JOBS.items()]
        receiver=next(j for j in self.spent_jobs if j['id']==143437904288)
        receiver['steps']=[dict(number=n, name=name, conclusion='success' if n==12 else 'skipped') for n,name
                           in enumerate(('Discover exact peer outcome', 'Fetch authenticated outcome by immutable artifact ID',
                                         'Receive bounded ciphertext and independently verify fixed private publication'),12)]
        self.spent_artifacts=[dict(id=aid,name=f'r210-{spent.RUN}-a1-s02-{suffix}',size_in_bytes=size,
                                   digest='sha256:'+digest,expires_at=expiry) for aid,(suffix,size,digest,expiry)
                              in spent.CONTROLS.items()]
        self.job_rows = []
        for jid, name, result in (
            (143296411052, 'Verify new generation and bind owner registration', 'success'),
            (143296598163, 'slot01 / Check owner lease, retention and free storage before interval', 'success'),
            (r.WORKER, 'slot01 / Compile APK slot 1', 'success'),
            (r.RECEIVER, 'slot01 / Receive private checkpoint slot 1', 'success'),
            (r.CERTIFIER, 'slot01 / Certify exact private result', 'failure'),
            (143409719768, 'Check terminal certificate', 'failure'), (9, 'slot02', 'skipped')):
            self.job_rows.append(dict(id=jid, run_id=r.RUN, run_attempt=1, head_sha=r.HEAD, status='completed',
                                      name=name, conclusion=result))

    def request(self, host, method, path, **kwargs):
        try:
            return super().request(host, method, path, **kwargs)
        finally:
            self.assets[-1].update(uploader={'login':'github-actions[bot]', 'id':41898282},
                                   created_at=self.run['created_at'])

    def metadata(self, path):
        if path.startswith(self.BASE+'/releases/assets/'):
            return next(row for row in self.assets if row['id'] == int(path.rsplit('/',1)[1]))
        origin_path = f'{self.BASE}/actions/runs/{r.RUN}'
        if path == origin_path: return self.latest
        if path == origin_path+'/attempts/1': return self.origin
        if path == origin_path+'/attempts/1/jobs?per_page=100':
            return {'total_count':len(self.job_rows), 'jobs':self.job_rows}
        consumed_path = f'{self.BASE}/actions/runs/{spent.RUN}'
        if path == consumed_path: return self.spent_latest
        if path == consumed_path+'/attempts/1': return self.spent_run
        if path == consumed_path+'/attempts/1/jobs?per_page=100':
            return {'total_count':len(self.spent_jobs),'jobs':self.spent_jobs}
        if path == consumed_path+'/artifacts?per_page=100':
            return {'total_count':len(self.spent_artifacts),'artifacts':self.spent_artifacts}
        return super().metadata(path)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.api = OriginService()
        self.a = self.api
        self.clock = datetime(2026,11,29,2,0,30,tzinfo=timezone.utc)
        self.enterContext(patch.object(owner, 'DESTINATION_HASH',owner.sha(owner.encode(self.a.dest))))
        self.enterContext(patch.object(owner, 'OWNER_WORK_SHA',owner.sha(b'private-test-work')))
        txn = dict(head=r.HEAD,genesis=r.GENESIS)
        src_ticket = dict(self.a.ticket, **txn, collector_ack_asset_id='lookup')
        src_ack = dict(self.a.ack, **txn)
        src_ticket['collector_ack_sha'] = owner.sha(owner.encode(src_ack))
        self.enterContext(patch.object(r, 'ACK_SHA', src_ticket['collector_ack_sha']))
        self.enterContext(patch.object(r, 'TICKET_SHA', owner.sha(owner.encode(src_ticket))))
        self.a.put(r.ACK, f'{owner.CAMPAIGN}-ack-{self.a.nonce}.json',owner.encode(src_ack))
        self.a.put(r.TICKET, owner.ticket_name(r.HEAD,None),owner.encode(src_ticket))
        claim = owner.holder_fields(r.HEAD,r.GENESIS,r.RUN,r.TICKET,r.TICKET_SHA,r.ACK,r.ACK_SHA,self.a.nonce)
        self.enterContext(patch.object(r,'CLAIM_SHA',owner.sha(owner.encode(claim))))
        self.enterContext(patch.object(r,'CLAIM_BYTES',len(owner.encode(claim))))
        self.enterContext(patch.dict(r.PARENT_CLAIM_FIELDS,prior_claim_sha=r.CLAIM_SHA))
        self.a.put(r.CLAIM,owner.CLAIM,owner.encode(claim),created='2026-11-28T00:00:25Z')
        self.a.assets[-1]['uploader']={'login':'github-actions[bot]','id':41898282}
        spent_common=dict(head=spent.HEAD,genesis=r.GENESIS,resume=r.SELECTOR,registration_nonce='c'*40)
        consumed_ack = dict(src_ack, **spent_common, observed_at='2026-11-28T10:59:10Z')
        consumed_ticket = dict(src_ticket, **spent_common, issued_at='2026-11-28T10:59:50Z',
                               collector_ack_sha=owner.sha(owner.encode(consumed_ack)))
        self.enterContext(patch.object(spent,'TICKET_SHA',owner.sha(owner.encode(consumed_ticket))))
        self.enterContext(patch.object(spent,'ACK_SHA',owner.sha(owner.encode(consumed_ack))))
        holder=owner.holder_fields(spent.HEAD,r.GENESIS,spent.RUN,spent.TICKET,spent.TICKET_SHA,spent.ACK,spent.ACK_SHA,
                                   consumed_ticket['registration_nonce'])
        holder.update(resume=r.SELECTOR,**r.PARENT_CLAIM_FIELDS)
        self.enterContext(patch.object(spent,'CLAIM_SHA',owner.sha(owner.encode(holder))))
        self.enterContext(patch.object(spent,'CLAIM_BYTES',len(owner.encode(holder))))
        self.enterContext(patch.dict(spent.PROOF,claim_sha256=spent.CLAIM_SHA))
        self.a.put(spent.TICKET,owner.ticket_name(spent.HEAD,r.SELECTOR),owner.encode(consumed_ticket))
        self.a.put(spent.ACK,owner.CAMPAIGN+'-ack-'+consumed_ack['registration_nonce']+'.json',owner.encode(consumed_ack))
        self.a.put(spent.CLAIM,owner.claim_name(r.SELECTOR,head=spent.HEAD),owner.encode(holder),created='2026-11-28T11:01:00Z')
        self.a.assets[-1]['uploader']={'login':'github-actions[bot]','id':41898282}
        intent = r.encode(dict(r.expected(),parts=[dict(bytes=r.SIZE,sha256=r.SHA)]))
        self.a.put(777,r.STEM+'intent.json',intent)
        for aid, name, size, digest in ((r.MANIFEST,r.STEM+'manifest.json',r.MANIFEST_BYTES,r.MANIFEST_SHA),
                                      (r.PART,r.STEM+'p00',r.SIZE,r.SHA)):
            self.a.assets.append(dict(id=aid,name=name,size=size,state='uploaded',digest='sha256:'+digest))
        self.a.prior_artifacts=[dict(id=r.OUTCOME,name=r.STEM+'outcome',size_in_bytes=r.OUTCOME_BYTES,
                                     digest='sha256:'+r.OUTCOME_SHA)]
        env = {'GITHUB_RUN_ID':str(self.a.run['id']), 'GITHUB_SHA':self.a.run['head_sha'],
               'GITHUB_REF':'refs/heads/'+owner.BRANCH, 'GITHUB_REPOSITORY':owner.REPO,
               'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','BARE_GENERATION':owner.VERSION,
               'GITHUB_WORKFLOW_REF':f'{owner.REPO}/{owner.WORKFLOW}@refs/heads/{owner.BRANCH}',
               'RUNNER_ENVIRONMENT':'github-hosted'}
        self.env=env
        self.event=dict(sender=owner.OWNER, repository={'id':owner.REPO_ID},
                        inputs={'mode':'build-apk', 'resume':json.dumps(r.SELECTOR)})

    def verify(self):
        return r.verify_origin(self.a,self.a.draft(owner.RELEASE_ID))

    def bind(self, read_only=False):
        return owner.bind(owner.PagedOwnerDraft(self.a), self.env, self.event,self.a.ticket_id,
                          owner.sha(self.a.bytes[self.a.ticket_id]),r.GENESIS,
                          clock=lambda:self.clock, verify_only=read_only)

    def new_registration(self):
        # Construct the consumed #66 owner documents from the old S1 and both preceding registrations.
        api = self.a
        api.s5_run = dict(api.spent_run, id=s5.RUN, head_sha=s5.HEAD, created_at='2026-11-28T18:00:00Z',
                          updated_at='2026-11-29T00:00:00Z')
        old = Service()
        old.nonce = 'd'*40
        old.ack_id, old.ticket_id = s5.ACK, s5.TICKET
        start, stop = '2026-11-28T17:30:00Z', '2026-11-29T01:00:00Z'
        for doc in (old.ack,old.ticket):
            doc.update(resume=r.SELECTOR, replaces=spent.PROOF, genesis=s5.GENESIS, head=s5.HEAD,
                       registration_nonce=old.nonce, expires_at='2026-12-06T09:00:00Z',
                       storage_valid_until='2027-01-05T09:00:00Z')
        old.ack.update(valid_until=old.ack['expires_at'], observed_at=start)
        old.ticket['issued_at'] = start
        old.deposit()
        self.enterContext(patch.object(s5,'ACK_SHA',owner.sha(old.bytes[s5.ACK])))
        self.enterContext(patch.object(s5,'TICKET_SHA',owner.sha(old.bytes[s5.TICKET])))
        holder = owner.holder_fields(s5.HEAD,s5.GENESIS,s5.RUN,s5.TICKET,s5.TICKET_SHA,s5.ACK,s5.ACK_SHA,old.nonce)
        holder.update(resume=r.SELECTOR, **r.PARENT_CLAIM_FIELDS, replaces=spent.PROOF)
        raw = owner.encode(holder)
        self.enterContext(patch.object(s5,'CLAIM_SHA',owner.sha(raw)))
        self.enterContext(patch.object(s5,'CLAIM_BYTES',len(raw)))
        for row in old.assets:
            row['created_at'] = start
        old.put(s5.CLAIM,owner.claim_name(r.SELECTOR,head=s5.HEAD),raw,created='2026-11-28T18:00:30Z')
        old.assets[-1]['uploader'] = {'login':'github-actions[bot]','id':41898282}
        api.assets.extend(old.assets)
        api.bytes.update(old.bytes)
        service_data = json.loads(Path(s5.__file__).with_name('s5-service210.json').read_text())
        jobs = [dict(id=i,name=n,conclusion=c,run_id=s5.RUN,run_attempt=1,head_sha=s5.HEAD,status='completed')
                for i,n,c in service_data['jobs']]
        for i in range(len(jobs),43):
            jobs.append(dict(id=-i,name='skipped',conclusion='skipped',run_id=s5.RUN,run_attempt=1,
                             head_sha=s5.HEAD,status='completed'))
        artifacts = [dict(id=i,name=n,size_in_bytes=b,digest=d,expires_at=t) for i,n,b,d,t in service_data['artifacts']]
        prefix = f'{api.BASE}/actions/runs/{s5.RUN}'
        replies = {prefix:api.s5_run, prefix+'/attempts/1':api.s5_run,
                   prefix+'/attempts/1/jobs?per_page=100':dict(total_count=43,jobs=jobs),
                   prefix+'/artifacts?per_page=100':dict(total_count=len(artifacts),artifacts=artifacts)}
        original_metadata = api.metadata
        self.enterContext(patch.object(api,'metadata',side_effect=lambda p: replies[p] if p in replies else original_metadata(p)))

        self.event['inputs']['resume'] = json.dumps(s5.SELECTOR)
        api.nonce='f'*40
        for doc in (api.ticket,api.ack):
            doc.update(resume=s5.SELECTOR, genesis=r.GENESIS, registration_nonce=api.nonce,
                       expires_at='2026-12-06T09:00:00Z', storage_valid_until='2027-01-05T09:00:00Z')
        api.ack.update(observed_at=stop, valid_until=api.ack['expires_at'])
        api.ticket['issued_at']=stop
        api.deposit()
        for row in api.assets:
            if row['id'] in (api.ticket_id,api.ack_id):
                row['created_at']=stop

    def test_s5_successor_claim_reads_all_three_registrations_and_cannot_be_reused(self):
        self.new_registration()
        with self.assertRaisesRegex(ValueError,'No first-attempt'): self.bind(read_only=True)
        result=self.bind()
        with patch.object(s5,'verify_origin') as checked:
            self.assertEqual(self.bind(read_only=True),result)
            self.assertEqual(self.bind(),result)
            checked.assert_not_called()
        self.assertEqual(self.a.posts,1)
        claim=json.loads(self.a.bytes[result['claim']])
        self.assertEqual(claim['resume'],s5.SELECTOR)
        self.assertNotIn('replaces',claim)
        self.assertEqual(claim['prior_claim_asset_id'],s5.CLAIM)
        self.assertEqual(claim['prior_claim_sha'],owner.sha(self.a.bytes[s5.CLAIM]))
        physical = next(row for row in self.a.assets if row['id'] == result['claim'])
        with patch.dict(physical,uploader=owner.OWNER),self.assertRaisesRegex(ValueError,'not from this CI'):
            self.bind(read_only=True)
        self.a.run['id']+=1
        self.env['GITHUB_RUN_ID']=str(self.a.run['id'])
        with self.assertRaises(ValueError): self.bind()
        self.assertEqual(self.a.posts,1)

    def test_missing_expired_action_transport_preserves_independent_private_proof(self):
        self.a.prior_artifacts=[]
        self.verify()

    def test_source_denies_later_output_or_failed_receipt_not_matching_this_stop(self):
        self.a.job_rows[-1]['conclusion']='success'
        with self.assertRaisesRegex(ValueError,'slots differ'): self.verify()
        self.a.job_rows[-1]['conclusion']='skipped'
        self.a.put(555,r.STEM+'apk.age',b'closed')
        with self.assertRaisesRegex(ValueError,'APK assets'): self.verify()
        self.a.assets.pop()
        self.a.sealed_caches=[{'id':123}]
        with self.assertRaisesRegex(ValueError,'cache'): self.verify()
        self.a.sealed_caches=[]
        self.a.prior_artifacts[0]['digest']='sha256:'+'a'*64
        with self.assertRaisesRegex(ValueError,'Artifact'): self.verify()
        self.a.latest['run_attempt']=2
        with self.assertRaisesRegex(ValueError,'latest'): self.verify()

    def test_foreign_original_claim_and_reused_owner_nonce_fail_before_claim_write(self):
        self.a.bytes[r.CLAIM]+=b' '
        with self.assertRaisesRegex(ValueError,'bytes'): self.verify()
        self.a.bytes[r.CLAIM]=self.a.bytes[r.CLAIM][:-1]
        self.new_registration()
        old_name=f"{owner.CAMPAIGN}-ack-{self.a.nonce}.json"
        self.a.assets.append(dict(next(x for x in self.a.assets if x['name']==old_name),id=123))
        with self.assertRaisesRegex(ValueError,'duplicate'): self.bind()
        self.assertEqual(self.a.posts,0)

    def test_selector_rejects_json_boolean_and_duplicates_and_other_versions(self):
        self.assertEqual(r.selector(json.dumps(r.SELECTOR)),r.SELECTOR)
        for raw in (json.dumps(dict(r.SELECTOR,ordinal=True)),json.dumps(dict(r.SELECTOR,origin_run=46480377137)),
                    json.dumps(r.SELECTOR).replace('{','{"ordinal":2,'), '[]', 'null'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):r.selector(raw)

    def test_replacement_requires_closed_attempt_and_no_new_output_on_any_route(self):
        for name, changes in (('run_still_active', {'status':'in_progress','conclusion':None}),
                              ('later_attempt', {'run_attempt':2}), ('successful_origin',{'conclusion':'success'})):
            with self.subTest(name=name), patch.dict(self.a.spent_latest, changes), self.assertRaises(ValueError):
                self.verify()
        with patch.dict(self.a.spent_jobs[-1], conclusion='success'), self.assertRaisesRegex(ValueError,'certification'):
            self.verify()
        receiver=next(j for j in self.a.spent_jobs if j['id']==143437904288)
        with patch.dict(receiver['steps'][1], conclusion='success'), self.assertRaisesRegex(ValueError,'publication'):
            self.verify()
        with patch.object(self.a,'spent_artifacts',[]), self.assertRaisesRegex(ValueError,'expiry'):
            spent.check_replacement(self.a,self.a.draft(owner.RELEASE_ID),now=self.clock)
        for extra in (dict(id=234,name=f'r210-{spent.RUN}-a1-s02-outcome'),dict(id=345,name='terminal')):
            with self.subTest(extra=extra), patch.object(self.a,'spent_artifacts',self.a.spent_artifacts+[extra]), \
                    self.assertRaisesRegex(ValueError,'Artifact'):
                self.verify()
        for name in (f'r210-{spent.RUN}-a1-s02-manifest.json',f'r210-{spent.RUN}-a1-s02-packet-000',
                     f'r210-{spent.RUN}-a1-s02-apk.age'):
            with self.subTest(name=name), patch.object(self.a,'assets',self.a.assets+[dict(id=12345,name=name)]), \
                    self.assertRaisesRegex(ValueError,'Private S2'):
                self.verify()
        with patch.object(self.a,'sealed_caches',[{'id':123}]), self.assertRaisesRegex(ValueError,'cache'):
            spent.check_replacement(self.a,self.a.draft(owner.RELEASE_ID))

    def test_new_registration_refuses_early_receipts_tampered_history_and_wrong_selector(self):
        self.new_registration()
        row=next(r for r in self.a.assets if r['id']==self.a.ack_id)
        with patch.dict(row,created_at='2026-11-28T15:00:00Z'),self.assertRaisesRegex(ValueError,'after #66'):
            self.bind()
        for aid in (r.CLAIM,r.TICKET,r.ACK,spent.CLAIM,spent.TICKET,spent.ACK,s5.CLAIM,s5.TICKET,s5.ACK):
            with self.subTest(aid=aid),patch.dict(self.a.bytes,{aid:b'foreign'}),self.assertRaisesRegex(ValueError,'bytes'):
                self.bind()
        with patch.dict(self.a.s5_run,status='in_progress',conclusion=None), self.assertRaises(ValueError):
            self.bind()
        with patch.dict(self.event['inputs'],resume=json.dumps(r.SELECTOR)),self.assertRaisesRegex(ValueError,'external checkpoint'):
            self.bind()
        for key,val in [('pickup_reserve_seconds',14400),('storage_valid_until','2027-01-05T10:00:00Z')]:
            with self.assertRaisesRegex(ValueError,'window'):origin.fixed_terms(dict(self.a.ticket,**{key:val}),self.a.ack)
        self.assertEqual(self.a.posts,0)

    def test_new_name_is_shared_across_candidate_heads_and_historical_names_are_readable(self):
        new=owner.claim_name(r.SELECTOR,head='c'*40)
        self.assertEqual(new,f'{owner.CAMPAIGN}-after-{spent.RUN}-claim.json')
        self.assertEqual(owner.claim_name(r.SELECTOR,head='d'*40),new)
        self.assertEqual(owner.claim_name(r.SELECTOR,head=spent.HEAD),f'{owner.CAMPAIGN}-after-{r.RUN}-claim.json')
        self.assertEqual(owner.claim_name(None),owner.CLAIM)

    def test_visibility_recheck_rejects_the_first_consumers_claim_name_and_holder(self):
        import visibility_retry210 as visibility
        self.new_registration()
        bound=self.bind()
        aid=bound['claim']
        head=self.env['GITHUB_SHA']
        ordinal=6
        run=int(self.env['GITHUB_RUN_ID'])
        ctx=dict(run=run,producer_sha=head,ordinal=ordinal)
        stem=f'r210-{run}-a1-s06'
        digest='9'*64
        url=f'https://github.com/{owner.REPO}/releases'
        release=dict(id=owner.RELEASE_ID,draft=True,published_at=None,created_at='2026-11-27T00:00:00Z',
                     target_commitish=owner.BRANCH,name='original',tag_name='tag',html_url=url+'/tag/tag',
                     url=f'{self.a.BASE}/releases/{owner.RELEASE_ID}',author=owner.OWNER)
        bot=dict(id=41898282,login='github-actions[bot]')
        def row(ri,name,size,sha):
            return dict(id=ri,name=name,state='uploaded',digest='sha256:'+sha,size=size,uploader=bot,
                        browser_download_url=url+'/download/tag/'+name,created_at=release['created_at'],
                        updated_at=release['created_at'])
        name=owner.claim_name(s5.SELECTOR,head=head)
        cr=row(aid,name,len(self.a.bytes[aid]),owner.sha(self.a.bytes[aid]))
        release['assets']=[cr,row(451,stem+'-manifest.json',818,digest),row(452,stem+'-p00',123,digest)]
        candidate=dict(claim=aid, manifest=451, manifest_sha=digest, assets=[[451,818,digest],[452,123,digest]])
        manifest=dict(parts=[dict(id=452,bytes=123,sha256=digest)])
        with tempfile.TemporaryDirectory() as temp:
            ev=Path(temp)/'event'; ev.write_text(json.dumps(self.event))
            with patch.dict(os.environ,GITHUB_EVENT_PATH=str(ev),R209_GENESIS=r.GENESIS), \
                    patch.object(visibility.normal,'list_private',return_value=release), \
                    patch.object(visibility.normal,'private_stem',return_value=stem):
                visibility.snapshot(self.a,ctx,candidate,manifest)
                with patch.dict(cr,name=owner.claim_name(r.SELECTOR,head=spent.HEAD)), \
                        self.assertRaisesRegex(ValueError,'current immutable claim'):
                    visibility.snapshot(self.a,ctx,candidate,manifest)
                bad=json.loads(self.a.bytes[aid]);bad['prior_claim_asset_id']=r.CLAIM;raw=owner.encode(bad)
                with patch.dict(self.a.bytes,{aid:raw}),patch.dict(cr,size=len(raw),digest='sha256:'+owner.sha(raw)), \
                        self.assertRaisesRegex(ValueError,'predecessor claim'):
                    visibility.snapshot(self.a,ctx,candidate,manifest)

    def test_state_change_from_certified_origin_to_s6_only(self):
        import s5_recovery210 as s5
        event=deepcopy(self.event)
        event['inputs']['resume'] = json.dumps(s5.SELECTOR)
        event['repository']['full_name']=owner.REPO
        env=dict(self.env,GITHUB_ACTOR='Areal-U')
        with tempfile.TemporaryDirectory() as tmp:
            ev=Path(tmp)/'event';ev.write_text(json.dumps(event))
            env.update(GITHUB_EVENT_PATH=str(ev),R210_RECOVERY_RECEIPT='bound receipt')
            with patch.dict(os.environ,env,clear=True),patch.object(s5,'compatible_checkout'), \
                    patch.object(campaign.bridge,'auth_api',return_value=self.a), \
                    patch.object(privacy,'accept',return_value=privacy.expected()) as take, \
                    patch.object(campaign.bridge,'output') as out:
                campaign.start()
                take.assert_called_once_with(self.a,'bound receipt')
                out.assert_called_once_with(genesis=s5.GENESIS,ordinal=6,parent=s5.SHA,parent_identity=s5.IDENTITY,
                                            origin=s5.RUN,manifest=s5.MANIFEST,manifest_sha=s5.MANIFEST_SHA)
        with self.assertRaises(ValueError):campaign.dispatch(dict(env,R28_SLOT='1'),event)
        with self.assertRaises(ValueError):campaign.dispatch(dict(env,R28_SLOT='3',R28_PARENT_RUN=str(r.RUN)),event)

    def test_actual_git_ancestry_and_immutable_input_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def git(*args):
                return subprocess.check_output(['git','-C',tmp,*args],text=True).strip()
            def commit(name):
                git('add','.')
                git('-c','user.email=nobody@example.invalid','-c','user.name=Fixture','commit','-qm',name)
                return git('rev-parse','HEAD')
            git('init','--quiet')
            for p in r.SOURCE_PATHS:
                f=root/p;f.parent.mkdir(parents=True,exist_ok=True)
                f.write_text('producer\n')
            qc=root/'preflight209/owner_apk.py'
            qc.write_text(Path(privacy.__file__).with_name('owner_apk.py').read_text())
            producer=commit('source')
            (root/'workflow').write_text('successor\n')
            consumer=commit('route')
            with patch.object(r,'HEAD',producer),patch.object(spent,'HEAD',producer),patch.object(r,'__file__',str(root/'preflight209/recovery210.py')):
                r.compatible_checkout(consumer)
                original_qc=qc.read_text()
                qc.write_text(original_qc.replace("VERSION = '2.0.10'","VERSION = '2.0.9'"))
                with self.assertRaisesRegex(ValueError,'different APK QC'):r.compatible_checkout(commit('changed settings'))
                qc.write_text(original_qc)
                (root/r.SOURCE_PATHS[0]).write_text('changed\n')
                with self.assertRaisesRegex(ValueError,'different source'):r.compatible_checkout(commit('changed input'))


if __name__=='__main__':
    unittest.main()
