"""Offline packet rescue from physical-style GitHub captures using disposable owner and CMS keys."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import receive_owner_packets as rescue
import test_outcome_transport as producer
from test_owner import Service
import checkpoint_packets as packets


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'needs age for disposable owner identity')
class OwnerPackets(unittest.TestCase):
    def setUp(self):
        self.producer = producer.OutcomeTransport()
        self.producer.setUp()
        self.addCleanup(self.producer.doCleanups)
        self.archive, _, key, _ = self.producer.make_candidate()
        self.enterContext(patch.dict(os.environ, {'GITHUB_ACTIONS':''}))
        self.enterContext(patch.object(rescue.owner, 'RECIPIENT', producer.owner_recovery.RECIPIENT))
        self.service = Service()
        s = self.service
        self.enterContext(patch.object(rescue.owner, 'DESTINATION_HASH', rescue.owner.sha(rescue.owner.encode(s.dest))))
        self.enterContext(patch.object(rescue.owner, 'OWNER_WORK_SHA',
                                       rescue.owner.sha(s.ticket['owner_receiver_work'].encode('utf-8'))))
        n = self.outcome = json.loads((self.producer.normal/'outcome.json').read_bytes())
        self.ctx = {k:n[k] for k in producer.owner_recovery.FIELDS}
        self.root = self.producer.tmp/'owner-inputs'
        self.root.mkdir(mode=0o700)
        self.args = SimpleNamespace(run=n['run'], slot=n['ordinal'], head=n['producer_sha'], claim=97,
                      parent=n['parent_sha'], parent_identity=n['parent_identity'], age_identity=key, inputs=self.root,
                      outcome_id=301,out=self.producer.tmp/'private-checkpoint.tar.zst')
        s.run.update(id=n['run'], head_sha=n['producer_sha'], updated_at='2026-11-28T03:00:00Z')
        for doc in (s.ack,s.ticket):
            doc.update(head=n['producer_sha'],genesis=n['parent_sha'],resume=None,
                       recipient=rescue.owner.RECIPIENT)
        s.deposit()
        claim=dict(schema=1,campaign=rescue.owner.CAMPAIGN,repository_id=rescue.owner.REPO_ID,
                   release_id=rescue.owner.RELEASE_ID,branch=rescue.owner.BRANCH,workflow=rescue.owner.WORKFLOW,
                   head=n['producer_sha'],genesis=n['parent_sha'],producer_attempt=1,origin_run=n['run'],
                   recipient=rescue.owner.RECIPIENT,destination_commitment=rescue.owner.DESTINATION_HASH,
                   ticket_sha=rescue.owner.sha(s.bytes[s.ticket_id]),ticket_asset_id=s.ticket_id,
                   collector_ack_sha=s.ticket['collector_ack_sha'],collector_ack_asset_id=s.ack_id,
                   registration_nonce=s.ticket['registration_nonce'])
        self.bot = dict(login=rescue.BOT[0],id=rescue.BOT[1])
        self.when = '2026-11-28T02:00:00Z'
        self.put(97,rescue.owner.CLAIM,rescue.owner.encode(claim))
        self.args.claim_sha=rescue.owner.sha(s.bytes[97])
        self.stem = f'r210-{n["run"]}-a1-s01-'
        self.put(301,self.stem+'packet-outcome.json',json.dumps(n,sort_keys=True).encode('ascii'))
        self.args.outcome_sha=rescue.owner.sha(s.bytes[301])
        data=(self.producer.normal/'checkpoint.cms').read_bytes()
        # Split this real CMS into two packets so omission and reordering are tested cheaply.
        self.enterContext(patch.object(packets,'PACKET_BYTES',(len(data)+1)//2))
        self.sidecars=[]
        for i in range(2):
            lo=i*packets.PACKET_BYTES
            material=data[lo:lo+packets.PACKET_BYTES]
            name=f'{self.stem}packet-{i:03}'
            digest=rescue.owner.sha(material)
            aid=310+2*i
            self.put(aid,name,material)
            piece=dict(schema='r210-checkpoint-piece-v1',claim=97,index=i,count=2,offset=lo,bytes=len(material),
                       sha256=digest,outcome=n,meter_barrier=False)
            cache=dict(id=810+i,key=packets.key(i),ref='refs/heads/'+rescue.owner.BRANCH,
                       version=packets.version('packet'),size_in_bytes=len(material)+4096)
            sidecar=dict(schema='bare-personal-210-private-packet-v1',release=rescue.owner.RELEASE_ID,piece=piece,
                         cache=cache,stage=dict(name=name,id=aid,bytes=len(material),sha256=digest))
            self.sidecars.append(sidecar)
            self.put(aid+1,name+'.json',packets.data(sidecar))
        self.release=dict(id=rescue.owner.RELEASE_ID,author=rescue.owner.OWNER,draft=True,
                          url=f'https://api.github.com/repos/{rescue.owner.REPO}/releases/{rescue.owner.RELEASE_ID}',
                          assets=[])
        self.job=dict(id=901,head_sha=n['producer_sha'],head_branch=rescue.owner.BRANCH,run_id=n['run'],run_attempt=1,
                      name='slot01 / Receive private checkpoint slot 1',status='completed',conclusion='failure',
                      started_at='2026-11-28T01:00:00Z',completed_at='2026-11-28T03:00:00Z')

    def put(self,aid,name,data):
        self.service.put(aid,name,data,self.when)
        self.service.assets[-1]['uploader']=self.bot

    def run_rescue(self):
        s=self.service
        for row in s.assets:
            aid=row['id']
            row.setdefault('url',f'https://api.github.com/repos/{rescue.owner.REPO}/releases/assets/{aid}')
            row.setdefault('updated_at',row['created_at'])
            (self.root/f'{aid}.bin').write_bytes(s.bytes[aid])
        for name,value in [('assets',s.assets),('release',self.release),('run',s.run),('publisher',self.job)]:
            (self.root/(name+'.json')).write_text(json.dumps(value))
        return rescue.take(self.args)

    def test_two_complete_packets_open_to_source_archive_and_replay(self):
        result=self.run_rescue()
        self.assertEqual(result['sha256'],rescue.qc.sha(self.archive))
        self.assertFalse(result['canonical_manifest'])
        self.assertEqual(self.args.out.read_bytes(),self.archive.read_bytes())
        self.assertEqual(self.args.out.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.run_rescue(),result)
        self.args.out.write_bytes(b'different previous recovery')
        with self.assertRaisesRegex(ValueError,'different object'):
            self.run_rescue()
        self.assertEqual(self.args.out.read_bytes(),b'different previous recovery')

    def test_claim_binds_current_campaign_origin_and_owner_registration(self):
        s = self.service
        row = next(r for r in s.assets if r['id'] == self.args.claim)
        claim = json.loads(s.bytes[self.args.claim])
        legacy = dict(claim)
        del legacy['registration_nonce']
        legacy['collector_registration_id'] = 'obsolete-test-registration'
        wrong_nonce = '0' * len(claim['registration_nonce'])
        self.assertNotEqual(wrong_nonce, claim['registration_nonce'])
        cases = (
            ('bare-personal-209-origin-claim.json', dict(claim, campaign='bare-personal-209'), 'Claim does not bind'),
            (rescue.owner.CLAIM, dict(claim, resume={'origin_run': 17}), 'Claim does not bind'),
            (rescue.owner.CLAIM, dict(claim, prior_claim_asset_id=88), 'Claim does not bind'),
            (rescue.owner.CLAIM, legacy, 'Claim does not bind'),
            (rescue.owner.CLAIM, dict(claim, registration_nonce=wrong_nonce), 'Different owner registration or ACK'),
        )
        for name, candidate, error in cases:
            value = rescue.owner.encode(candidate)
            sha = rescue.owner.sha(value)
            with self.subTest(name=name, claim_sha=sha), patch.dict(s.bytes, {row['id']: value}), \
                    patch.dict(row, name=name, digest='sha256:'+sha, size=len(value)), \
                    patch.object(self.args, 'claim_sha', sha), self.assertRaisesRegex(ValueError, error):
                self.run_rescue()
            self.assertFalse(self.args.out.exists())

    def test_foreign_origin_missing_data_and_wrong_key(self):
        s=self.service
        for obj, changes in [(self.args.__dict__,{'claim_sha':'f'*64}), (self.args.__dict__,{'outcome_id':97}),
                             (self.args.__dict__,{'outcome_sha':'f'*64}), (self.args.__dict__,{'parent_identity':'f'*64}),
                             (self.release,{'id':10}), (self.release,{'draft':False}), (self.release,{'author':self.bot}),
                             (s.run,{'run_attempt':2}), (s.run,{'id':777}), (self.job,{'head_sha':'9'*40}),
                             (self.job,{'status':'in_progress'}),(s.bytes,{310:s.bytes[310][::-1]}),
                             (s.bytes,{s.ticket_id:s.bytes[s.ticket_id]+b' '}),(s.bytes,{s.ack_id:b'{}'})]:
            with self.subTest(changes=list(changes)), patch.dict(obj,changes), self.assertRaises((ValueError,KeyError)):
                self.run_rescue()
            self.assertFalse(self.args.out.exists())
        missing=s.assets.pop()
        with self.assertRaisesRegex(ValueError,'missing or unexpected'):
            self.run_rescue()
        s.assets.append(missing)
        self.put(399,self.stem+'manifest.json',b'{}')
        with self.assertRaisesRegex(ValueError,'canonical publication'):
            self.run_rescue()
        s.assets.pop()
        other=self.root/'disposable-other-identity'
        subprocess.run(['age-keygen','-o',other],capture_output=True,check=True)
        with patch.object(self.args,'age_identity',other), self.assertRaises(subprocess.CalledProcessError):
            self.run_rescue()
        self.assertFalse(self.args.out.exists())

    def test_false_packet_receipt_with_physically_consistent_digest_is_rejected(self):
        s=self.service
        for section, changes in [('cache',{'key':'another-key'}),('cache',{'version':'0'*64}),('cache',{'id':810}),
                                 ('piece',{'index':0}),('piece',{'offset':0}),('piece',{'claim':18}),
                                 ('stage',{'id':310}),('root',{'release':1})]:
            modified=copy.deepcopy(self.sidecars[1])
            (modified if section=='root' else modified[section]).update(changes)
            payload=packets.data(modified)
            row=next(r for r in s.assets if r['id']==313)
            with self.subTest(changes=changes), patch.dict(s.bytes,{313:payload}), \
                    patch.dict(row,size=len(payload),digest='sha256:'+rescue.owner.sha(payload)), self.assertRaises(ValueError):
                self.run_rescue()
            self.assertFalse(self.args.out.exists())


class SuccessorRegistration(unittest.TestCase):
    """Exercise the registration gate with all six physical-style files in an isolated owner directory."""

    def setUp(self):
        import tempfile
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner, pin = rescue.owner, rescue.pin
        previous, current = Service(), Service()
        self.enterContext(patch.object(owner, 'DESTINATION_HASH', owner.sha(owner.encode(previous.dest))))
        self.enterContext(patch.object(owner, 'OWNER_WORK_SHA', owner.sha(previous.ticket['owner_receiver_work'].encode())))
        previous.ticket_id, previous.ack_id = pin.TICKET, pin.ACK
        current.ticket_id, current.ack_id = 70, 71
        self.head = 'a'*40
        for s, nonce, head, resume in ((previous,'1'*32,pin.HEAD,None),(current,'2'*32,self.head,pin.SELECTOR)):
            s.nonce = nonce
            for doc in (s.ticket, s.ack):
                doc.update(head=head, genesis=pin.GENESIS, resume=resume, registration_nonce=nonce)
            s.deposit()
        prior_ticket_sha=owner.sha(previous.bytes[pin.TICKET])
        prior_ack_sha=owner.sha(previous.bytes[pin.ACK])
        self.prior = owner.holder_fields(pin.HEAD,pin.GENESIS,pin.RUN,pin.TICKET,prior_ticket_sha,
                                        pin.ACK,prior_ack_sha,previous.nonce)
        prior_bytes=owner.encode(self.prior)
        previous.put(pin.CLAIM,owner.CLAIM,prior_bytes,'2026-11-27T23:00:00Z')
        self.enterContext(patch.multiple(pin, TICKET_SHA=prior_ticket_sha, ACK_SHA=prior_ack_sha,
                     CLAIM_SHA=owner.sha(prior_bytes), CLAIM_BYTES=len(prior_bytes),
                     PARENT_CLAIM_FIELDS=dict(prior_claim_asset_id=pin.CLAIM, prior_claim_sha=owner.sha(prior_bytes))))
        self.claim = owner.holder_fields(self.head,pin.GENESIS,75,current.ticket_id,owner.sha(current.bytes[current.ticket_id]),
                                        current.ack_id,owner.sha(current.bytes[current.ack_id]),current.nonce)
        self.claim.update(resume=pin.SELECTOR,prior_claim_asset_id=pin.CLAIM,prior_claim_sha=pin.CLAIM_SHA)
        claim_bytes=owner.encode(self.claim)
        current.put(72,owner.claim_name(pin.SELECTOR),claim_bytes,'2026-11-28T01:00:00Z')
        self.rows=previous.assets+current.assets
        for row in self.rows:
            aid=row['id']
            row.update(url=f'https://api.github.com/repos/{owner.REPO}/releases/assets/{aid}',updated_at=row['created_at'])
            if aid in (72,pin.CLAIM):
                row['uploader']=dict(login=rescue.BOT[0],id=rescue.BOT[1])
            data=previous.bytes[aid] if aid in previous.bytes else current.bytes[aid]
            (self.root/f'{aid}.bin').write_bytes(data)
        self.run=dict(created_at='2026-11-28T00:01:00Z',updated_at='2026-11-28T03:00:00Z')
        self.args=SimpleNamespace(inputs=self.root,run=75,slot=2,head=self.head,claim=72,claim_sha=owner.sha(claim_bytes),
                                  parent=pin.SHA,parent_identity=pin.IDENTITY)

    def validate(self):
        rescue.original(self.args,rescue.qc.origin(self.args),self.rows,self.run)

    def test_successor_documents_bind_both_registrations_and_s2_parent(self):
        self.validate()
        pin=rescue.pin
        for key in ('parent','parent_identity'):
            with self.subTest(key=key), patch.object(self.args,key,'0'*64), self.assertRaisesRegex(ValueError,'slot two'):
                self.validate()
        with patch.object(self.args,'slot',3), patch.object(self.args,'parent','e'*64), patch.object(self.args,'parent_identity','f'*64):
            self.validate()
        with patch.object(self.args,'slot',1), self.assertRaises(ValueError):
            self.validate()
        for foreign in (dict(prior_claim_asset_id=pin.CLAIM+1),dict(prior_claim_sha='0'*64),
                        dict(resume=dict(pin.SELECTOR,ordinal=True))):
            self.mutate(72,self.claim|foreign)

    def mutate(self, aid, doc):
        row=next(r for r in self.rows if r['id']==aid)
        path=self.root/f'{aid}.bin'
        saved=path.read_bytes()
        raw=rescue.owner.encode(doc)
        digest=rescue.owner.sha(raw)
        try:
            path.write_bytes(raw)
            supplied=digest if aid==self.args.claim else self.args.claim_sha
            with patch.dict(row,size=len(raw),digest='sha256:'+digest), patch.object(self.args,'claim_sha',supplied), self.assertRaises(ValueError):
                self.validate()
        finally:
            path.write_bytes(saved)

    def test_replaced_or_missing_original_claim_ticket_or_ack_fails_closed(self):
        for aid in (rescue.pin.CLAIM,rescue.pin.TICKET,rescue.pin.ACK,70,71):
            with self.subTest(id=aid):
                doc=json.loads((self.root/f'{aid}.bin').read_bytes())
                self.mutate(aid,doc|{'registration_nonce':'3'*32})
                with patch.object(self,'rows',[r for r in self.rows if r['id']!=aid]), self.assertRaises(ValueError):
                    self.validate()
