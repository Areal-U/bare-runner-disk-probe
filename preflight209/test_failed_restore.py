"""Exercise the consumed original claim and the distinct, one-use continuation claim."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from test_owner import Service
import owner
import receive_owner_packets as packets

failed = owner.failed_restore
parent = owner.s1_209_parent
NOW = datetime(2026,11,30,5,tzinfo=timezone.utc)
STAMP = '2026-11-30T05:00:00Z'
BOT = dict(id=41898282,login='github-actions[bot]')


class FailedService(Service):
    def __init__(self):
        super().__init__()
        self.old = {**failed.ORIGIN['run'], 'repository':{'id':owner.REPO_ID}, 'head_repository':{'id':owner.REPO_ID},
                    'actor':owner.OWNER, 'head_commit':{'tree_id':failed.ORIGIN['tree'],'id':failed.HEAD}}
        self.jobs = [{**row,'run_id':failed.RUN,'head_sha':failed.HEAD,'status':'completed','run_attempt':1,
                      'steps':[dict(number=n,name=s,conclusion='failure') for n,s in row['failed_steps']]}
                     for row in failed.ORIGIN['jobs']]
        workflow = dict(id=failed.RUN,head_sha=failed.HEAD,head_branch=owner.BRANCH,
                        repository_id=owner.REPO_ID,head_repository_id=owner.REPO_ID)
        self.controls = [{**row,'expired':False,'workflow_run':workflow} for row in failed.ORIGIN['artifacts']]

    def metadata(self,path):
        q = urlsplit(path).path
        src = f'{self.BASE}/actions/runs/{failed.RUN}'
        if q == src:
            return self.old
        if q == src+'/attempts/1/jobs':
            return dict(total_count=len(self.jobs),jobs=self.jobs)
        if q == src+'/artifacts':
            return dict(total_count=len(self.controls),artifacts=self.controls)
        return super().metadata(path)


class ConsumedS1(unittest.TestCase):
    def setUp(self):
        self.s = s = FailedService()
        self.api = owner.PagedOwnerDraft(s)
        self.head = '5'*40
        s.run.update(head_sha=self.head,created_at=STAMP)
        self.env = dict(GITHUB_REPOSITORY=owner.REPO,GITHUB_REF='refs/heads/'+owner.BRANCH,GITHUB_RUN_ATTEMPT='1',
                        GITHUB_EVENT_NAME='workflow_dispatch',GITHUB_RUN_ID='118',GITHUB_SHA=self.head,
                        RUNNER_ENVIRONMENT='github-hosted')
        self.event = dict(sender=owner.OWNER,repository={'id':owner.REPO_ID},
                          inputs={'mode':'build-apk','resume':json.dumps(parent.SELECTOR)})
        self.enterContext(patch.object(parent,'verify_checkout'))
        self.enterContext(patch.object(owner,'DESTINATION_HASH',owner.sha(owner.encode(s.dest))))
        original = dict(schema=1, campaign=owner.CAMPAIGN,repository_id=owner.REPO_ID,release_id=owner.RELEASE_ID,
                        branch=owner.BRANCH,workflow=owner.WORKFLOW,head=parent.HEAD,genesis=parent.GENESIS,
                        producer_attempt=1,origin_run=parent.RUN,recipient=owner.RECIPIENT,
                        destination_commitment=owner.DESTINATION_HASH)
        self.enterContext(patch.object(parent,'CLAIM_SHA',owner.sha(owner.encode(original))))
        s.prior[parent.RUN] = {**s.old,'id':parent.RUN,'head_sha':parent.HEAD}
        s.put(parent.CLAIM,f'{owner.CAMPAIGN}-after-{owner.preserved.RUN}-claim.json',owner.encode(original))
        old_nonce = 'b'*40
        old_id = 'Automation_'+'c'*32
        old = dict(registration_nonce=old_nonce,collector_registration_id=old_id,head=failed.HEAD,
                   destinations=s.dest,resume=parent.SELECTOR)
        old_ack = owner.encode(old)
        old_ticket = owner.encode({**old,'collector_ack_sha':owner.sha(old_ack)})
        s.put(700,'bare-personal-209-ack-'+old_nonce+'.json',old_ack)
        s.put(701,f'bare-personal-209-{failed.HEAD}-after-{parent.RUN}-ticket.json',old_ticket)
        first = {**original,'origin_run':failed.RUN,'head':failed.HEAD,'prior_claim_asset_id':parent.CLAIM,
                 'resume':parent.SELECTOR,'collector_registration_id':old_id,
                 'ticket_asset_id':701,'ticket_sha':owner.sha(old_ticket),
                 'collector_ack_asset_id':700,'collector_ack_sha':owner.sha(old_ack)}
        raw = owner.encode(first).ljust(1018,b' ')
        self.assertEqual(len(raw),1018)
        s.put(failed.CLAIM,failed.PREVIOUS_NAME,raw)
        s.assets[-1]['uploader']=BOT
        self.enterContext(patch.object(failed,'CLAIM_SHA',owner.sha(raw)))
        self.enterContext(patch.dict(failed.PROOF,claim_sha256=owner.sha(raw)))
        for doc in (s.ack,s.ticket):
            doc.update(head=self.head,resume=parent.SELECTOR,genesis=parent.GENESIS,failed_restore_origin=failed.PROOF.copy(),
                       intermediate_outcome_pickup=True)
        s.ack.update(observed_at='2026-11-30T04:50:00Z');s.ticket.update(issued_at='2026-11-30T04:52:00Z')
        s.deposit()

    def bind(self,**kw):
        return owner.bind(self.api,self.env,self.event,self.s.ticket_id,owner.sha(self.s.bytes[self.s.ticket_id]),
                          parent.GENESIS,clock=lambda:NOW,**kw)

    def trial(self):
        return owner.parent_run(self.api,self.api.draft(owner.RELEASE_ID),parent.SELECTOR,self.head,
                                parent.GENESIS,118,NOW,require_unclaimed=True,now=NOW)

    def test_trial_bind_repeat_lease_terminal_and_duplicate(self):
        self.assertEqual(self.trial(),parent.CLAIM)
        self.assertEqual(self.s.posts,0)
        with self.assertRaisesRegex(ValueError,'No first-attempt'):
            self.bind(verify_only=True)
        first=self.bind()
        self.assertEqual(first,self.bind())
        self.assertEqual(first,self.bind(verify_only=True))
        self.assertEqual(first['claim'],self.bind(verify_only=True,terminal_delivery=True)['claim'])
        last = self.s.assets[-1]
        self.assertEqual(last['name'],failed.NAME)
        claim=json.loads(self.s.bytes[last['id']])
        self.assertEqual((claim['failed_restore_origin'],claim['prior_claim_asset_id']),(failed.PROOF,parent.CLAIM))
        with self.assertRaisesRegex(ValueError,'already holds'):
            self.trial()
        self.s.run['id']=119; self.env['GITHUB_RUN_ID']='119'
        with self.assertRaises(ValueError):
            self.bind()
        self.assertEqual(self.s.posts,1)
        self.assertEqual(owner.sha(self.s.bytes[failed.CLAIM]),failed.CLAIM_SHA)

    def test_private_receiver_reads_the_new_claim(self):
        first = self.bind()
        aid = first['claim']
        self.s.assets[-1].update(uploader=BOT, created_at=STAMP)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for row in self.s.assets:
                row.update(url=f'https://api.github.com/repos/{owner.REPO}/releases/assets/{row["id"]}',
                           updated_at=row['created_at'])
                (root/f'{row["id"]}.bin').write_bytes(self.s.bytes[row['id']])
            args = SimpleNamespace(claim=aid,claim_sha=owner.sha(self.s.bytes[aid]),inputs=root,
                                   parent=parent.SHA,parent_identity=parent.IDENTITY)
            ctx = dict(producer_sha=self.head,run=118,ordinal=2)
            run = dict(created_at=STAMP,updated_at=STAMP)
            with patch.object(packets.qc,'sha',wraps=packets.qc.sha) as digest:
                packets.original(args,ctx,self.s.assets,run)
                self.assertTrue(digest.called)
            last=self.s.assets[-1]
            with patch.dict(last,name=failed.PREVIOUS_NAME),self.assertRaises(ValueError):
                packets.original(args,ctx,self.s.assets,run)

    def test_changed_old_provider_state_and_extra_output(self):
        def reject():
            with self.assertRaises(ValueError):
                self.trial()
        for key,value in (('conclusion','success'),('head_sha',self.head),('run_attempt',2)):
            with patch.dict(self.s.old,{key:value}):
                reject()
        with patch.dict(self.s.jobs[0],conclusion='failure'):
            reject()
        with patch.dict(self.s.controls[0],digest='sha256:'+'0'*64):
            reject()
        old=next(x for x in self.s.assets if x['id']==failed.CLAIM)
        with patch.dict(old,size=900): reject()
        with patch.dict(self.s.bytes,{failed.CLAIM:b'bad'}): reject()
        self.s.sealed_caches.append({'id':410,'key':'sealed'})
        reject()
        self.s.sealed_caches.clear()
        self.s.put(811,f'r209-{failed.RUN}-a1-s02-manifest.json',b'{}')
        reject()

    def test_new_owner_must_witness_actual_stop(self):
        for field,value in (('outcome_zip_sha256','0'*64),('claim_asset_id',99),('run',parent.RUN)):
            with self.subTest(field=field),patch.dict(self.s.ack['failed_restore_origin'],{field:value}):
                with self.assertRaises(ValueError):
                    failed.owner_proof(self.s.ticket,self.s.ack)
        with patch.dict(self.s.ack,observed_at='2026-11-30T04:19:00Z'):
            with self.assertRaises(ValueError):
                failed.owner_proof(self.s.ticket,self.s.ack)
        for key,value in (('registration_nonce','b'*40),('collector_registration_id','Automation_'+'c'*32)):
            with patch.dict(self.s.ticket,{key:value}):
                with self.assertRaisesRegex(ValueError,'independent registration'):
                    failed.independent_registration(self.api,self.api.draft(owner.RELEASE_ID),self.s.ticket,self.s.ack,
                                                    owner.doc,owner.instant)


if __name__ == '__main__':
    unittest.main()
