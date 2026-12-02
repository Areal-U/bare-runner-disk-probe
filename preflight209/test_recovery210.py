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
from test_owner import Service


class OriginService(Service):
    def __init__(self):
        super().__init__()
        self.origin = dict(self.run, id=r.RUN, head_sha=r.HEAD, status='completed', conclusion='failure',
                           updated_at='2026-11-28T10:58:59Z')
        self.run['created_at'] = '2026-11-29T02:00:00Z'
        self.latest = self.origin.copy()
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

    def metadata(self, path):
        origin_path = f'{self.BASE}/actions/runs/{r.RUN}'
        if path == origin_path: return self.latest
        if path == origin_path+'/attempts/1': return self.origin
        if path == origin_path+'/attempts/1/jobs?per_page=100':
            return {'total_count':len(self.job_rows), 'jobs':self.job_rows}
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
        intent = r.encode(dict(privacy.expected(),parts=[dict(bytes=r.SIZE,sha256=r.SHA)]))
        self.a.put(777,r.STEM+'intent.json',intent)
        for aid, name, size, digest in privacy.assets():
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
        self.a.nonce='f'*40
        for doc in (self.a.ticket,self.a.ack):
            doc.update(resume=r.SELECTOR, genesis=r.GENESIS,registration_nonce=self.a.nonce)
        self.a.deposit()

    def test_successor_claim_binds_both_registrations_and_cannot_be_reused(self):
        self.verify()
        self.new_registration()
        with self.assertRaisesRegex(ValueError,'No first-attempt'): self.bind(read_only=True)
        result=self.bind()
        self.assertEqual(self.bind(read_only=True),result)
        self.assertEqual(self.a.posts,1)
        claim=json.loads(self.a.bytes[result['claim']])
        self.assertEqual(claim['resume'],r.SELECTOR)
        self.assertEqual(claim['prior_claim_asset_id'],r.CLAIM)
        self.assertEqual(claim['prior_claim_sha'],owner.sha(self.a.bytes[r.CLAIM]))
        with self.assertRaisesRegex(ValueError,'already owns'): self.verify()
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
        # A new head/selector may never use a recycled registration.
        orig, ack, claim=r.origin_owner(self.a,self.a.draft(owner.RELEASE_ID))
        with patch.object(r,'origin_owner',return_value=(dict(orig,registration_nonce=self.a.nonce),ack,claim)):
            with self.assertRaisesRegex(ValueError,'reuses'):self.bind()
        self.assertEqual(self.a.posts,0)

    def test_selector_rejects_json_boolean_and_duplicates_and_other_versions(self):
        self.assertEqual(r.selector(json.dumps(r.SELECTOR)),r.SELECTOR)
        for raw in (json.dumps(dict(r.SELECTOR,ordinal=True)),json.dumps(dict(r.SELECTOR,origin_run=46480377137)),
                    json.dumps(r.SELECTOR).replace('{','{"ordinal":2,'), '[]', 'null'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):r.selector(raw)

    def test_state_change_from_certified_origin_to_s2_only(self):
        event=deepcopy(self.event)
        event['repository']['full_name']=owner.REPO
        env=dict(self.env,GITHUB_ACTOR='Areal-U')
        with tempfile.TemporaryDirectory() as tmp:
            ev=Path(tmp)/'event';ev.write_text(json.dumps(event))
            env.update(GITHUB_EVENT_PATH=str(ev),R210_RECOVERY_RECEIPT='bound receipt')
            with patch.dict(os.environ,env,clear=True),patch.object(r,'compatible_checkout'), \
                    patch.object(campaign.bridge,'auth_api',return_value=self.a), \
                    patch.object(privacy,'accept',return_value=privacy.expected()) as take, \
                    patch.object(campaign.bridge,'output') as out:
                campaign.start()
                take.assert_called_once_with(self.a,'bound receipt')
                out.assert_called_once_with(genesis=r.GENESIS,ordinal=2,parent=r.SHA,parent_identity=r.IDENTITY,
                                            origin=r.RUN,manifest=r.MANIFEST,manifest_sha=r.MANIFEST_SHA)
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
            with patch.object(r,'HEAD',producer),patch.object(r,'__file__',str(root/'preflight209/recovery210.py')):
                r.compatible_checkout(consumer)
                original_qc=qc.read_text()
                qc.write_text(original_qc.replace("VERSION = '2.0.10'","VERSION = '2.0.9'"))
                with self.assertRaisesRegex(ValueError,'different APK QC'):r.compatible_checkout(commit('changed settings'))
                qc.write_text(original_qc)
                (root/r.SOURCE_PATHS[0]).write_text('changed\n')
                with self.assertRaisesRegex(ValueError,'different source'):r.compatible_checkout(commit('changed input'))


if __name__=='__main__':
    unittest.main()
