"""Exercise owner bind and lease with the public run/job evidence and synthetic private assets."""
from datetime import timedelta
import hashlib
import json
import os
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from test_unpublished_cold import UnpublishedService, campaign, cold, failure, owner
import preserved_cold as prior


def jobs(run, summary):
    return dict(total_count=len(summary), jobs=[
        dict(id=j['id'], name=j['name'], conclusion=j['conclusion'], head_sha=run['head_sha'],
             run_attempt=1, run_id=run['id'], status='completed',
             steps=[dict(number=n, name=name, conclusion='failure') for n, name in j['failed_steps']])
        for j in summary])


class RetainedService(UnpublishedService):
    def __init__(self):
        super().__init__()
        self.old_run = dict(prior.ORIGIN['run'], actor=owner.OWNER, repository={'id': owner.REPO_ID},
                            head_repository={'id': owner.REPO_ID}, head_commit={'id': prior.HEAD, 'tree_id': prior.TREE})
        self.saved = dict(prior.ORIGIN['rescue'], repository={'id': owner.REPO_ID},
                          head_repository={'id': owner.REPO_ID})
        self.old_jobs = jobs(self.old_run, prior.ORIGIN['jobs'])
        self.rescue_jobs = jobs(self.saved, prior.ORIGIN['rescue_jobs'])
        physical = dict(id=prior.RUN, head_sha=prior.HEAD, head_branch=owner.BRANCH, repository_id=owner.REPO_ID,
                        head_repository_id=owner.REPO_ID)
        self.old_artifacts = [dict(a, workflow_run=physical, expired=False) for a in prior.ORIGIN['artifacts']]
        self.ack['head'] = self.ticket['head'] = prior.HEAD
        self.deposit()
        self.retained_claim = 1500
        claim = dict(schema=1, campaign=owner.CAMPAIGN, repository_id=owner.REPO_ID, release_id=owner.RELEASE_ID,
                     branch=owner.BRANCH, workflow=owner.WORKFLOW, origin_run=prior.RUN, producer_attempt=1,
                     head=prior.HEAD, genesis=self.genesis, ticket_asset_id=self.ticket_id,
                     ticket_sha=owner.sha(self.bytes[self.ticket_id]), collector_ack_asset_id=self.ack_id,
                     collector_ack_sha=owner.sha(self.bytes[self.ack_id]), prior_claim_asset_id=self.previous_claim_id,
                     resume=failure.SELECTOR.copy(), collector_registration_id=self.ack['collector_registration_id'],
                     recipient=owner.RECIPIENT, destination_commitment=owner.sha(owner.encode(self.dest)))
        self.put(self.retained_claim, f'{owner.CAMPAIGN}-after-{failure.RUN}-claim.json', owner.encode(claim),
                 '2026-11-28T18:09:00Z')
        self.assets[-1]['uploader'] = dict(id=41898282, login='github-actions[bot]')
        parts = []
        for i in range(5):
            size = 37 + i
            data = bytes([i]*size)
            aid = 1700 + i
            self.put(aid, f'{prior.STEM}outcome-{prior.ZIP_ID}-zip-p{i:02}', data)
            parts.append([aid, size, owner.sha(data)])
        self.parts_commitment = hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()
        self.retained_proof = dict(claim_asset_id=self.retained_claim, claim_sha256=owner.sha(owner.encode(claim)),
                                   ledger_sha256=prior.LEDGER_SHA, ledger_state='recovery-pending',
                                   outcome_sha256=prior.ZIP_SHA, intermediate_outcome_pickup=True)
        self.ack_id, self.ticket_id = 1600, 1601
        self.nonce = 'e' * 40
        for obj in (self.ack, self.ticket):
            del obj['unpublished_origin']
            obj.update(head=self.run['head_sha'], resume=prior.SELECTOR.copy(), registration_nonce=self.nonce,
                       collector_registration_id='Automation_' + '8' * 32, preserved_origin=self.retained_proof.copy())
        self.ack['observed_at'] = '2026-11-29T02:01:00Z'
        self.ticket['issued_at'] = '2026-11-29T02:02:00Z'
        self.run['created_at'] = '2026-11-29T02:04:00Z'
        self.read_ids = []

    def download(self, aid, size, digest, out):
        self.read_ids.append(aid)
        return super().download(aid, size, digest, out)

    def metadata(self, path):
        part = urlsplit(path).path
        prefix = self.BASE + '/actions/runs/'
        for run, view in ((self.old_run, self.old_jobs), (self.saved, self.rescue_jobs)):
            if part == prefix + str(run['id']):
                return run
            if part == prefix + str(run['id']) + '/attempts/1/jobs':
                return view
        if part == prefix + str(prior.RUN) + '/artifacts':
            return dict(total_count=len(self.old_artifacts), artifacts=self.old_artifacts)
        return super().metadata(path)


class PreservedCold(unittest.TestCase):
    def setUp(self):
        self.s = RetainedService()
        self.enterContext(patch.object(owner, 'DESTINATION_HASH', owner.sha(owner.encode(self.s.dest))))
        for module, const, aid, proof in (
            (cold, 'ORIGIN_CLAIM_COMMITMENT', self.s.origin_claim, self.s.proof),
            (failure, 'CLAIM_COMMITMENT', self.s.previous_claim_id, self.s.closed_proof),
            (prior, 'CLAIM_COMMITMENT', self.s.retained_claim, self.s.retained_proof)):
            self.enterContext(patch.object(module, const, cold.claim_commitment(aid, proof['claim_sha256'])))
        self.enterContext(patch.object(prior, 'PARTS_COMMITMENT', self.s.parts_commitment))
        self.env = dict(GITHUB_REPOSITORY=owner.REPO, GITHUB_REF='refs/heads/' + owner.BRANCH,
                        GITHUB_RUN_ATTEMPT='1', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_ACTOR=owner.OWNER['login'],
                        GITHUB_RUN_ID=str(self.s.run['id']), GITHUB_SHA=self.s.run['head_sha'],
                        RUNNER_ENVIRONMENT='github-hosted')
        self.event = dict(sender=owner.OWNER, repository={'id': owner.REPO_ID},
                          inputs=dict(mode='build-apk', resume=json.dumps(prior.SELECTOR)))
        self.now = owner.instant(self.s.run['created_at']) + timedelta(seconds=30)

    def bind(self, lease=False):
        return owner.bind(owner.PagedOwnerDraft(self.s), self.env, self.event, 'lookup',
                          owner.sha(self.s.bytes[self.s.ticket_id]), self.s.genesis,
                          verify_only=lease, clock=lambda: self.now)

    def test_genesis_only_one_claim_and_original_bytes_intact(self):
        with patch.dict(os.environ, dict(self.env, R209_RESUME=self.event['inputs']['resume'])), \
                patch.object(campaign.n.b, 'output') as output:
            campaign.start()
        output.assert_called_once_with(ordinal=1, parent=self.s.genesis, parent_identity=self.s.genesis,
                                       genesis=self.s.genesis, origin='', manifest='', manifest_sha='')
        self.s.deposit()
        before = self.s.bytes.copy()
        accepted = self.bind()
        self.assertEqual(accepted, self.bind(lease=True))
        self.assertEqual(accepted, self.bind())
        self.assertEqual(self.s.posts, 1)
        self.assertEqual(set(self.s.read_ids).intersection(range(1700, 1705)), set())
        self.assertTrue(all(self.s.bytes[k] == v for k, v in before.items()))
        claim = json.loads(self.s.bytes[accepted['claim']])
        self.assertEqual((claim['prior_claim_asset_id'], claim['resume']), (self.s.retained_claim, prior.SELECTOR))
        self.s.run['id'] += 1
        self.env['GITHUB_RUN_ID'] = str(self.s.run['id'])
        with self.assertRaises(ValueError):
            self.bind()
        self.assertEqual(self.s.posts, 1)

    def test_owner_approval_requires_exact_ledger_origin_and_independent_registration(self):
        for field, wrong in [('ledger_sha256', '0'*64), ('ledger_state', 'closed-no-apk'), ('claim_asset_id', 3),
                             ('claim_sha256', 'f'*64), ('outcome_sha256', '2'*64), ('intermediate_outcome_pickup', 1)]:
            for both in (False, True):
                with self.subTest(field=field, both=both):
                    self.s = RetainedService()
                    self.s.ack['preserved_origin'][field] = wrong
                    if both:
                        self.s.ticket['preserved_origin'][field] = wrong
                    self.s.deposit()
                    with self.assertRaises(ValueError):
                        self.bind()
                    self.assertEqual(self.s.posts, 0)
        for aid in (1001, 1201, 1401):
            for field in ('collector_registration_id', 'registration_nonce'):
                with self.subTest(aid=aid, field=field):
                    self.s = RetainedService()
                    old = json.loads(self.s.bytes[aid])
                    for obj in (self.s.ack, self.s.ticket):
                        obj[field] = old[field]
                    if field == 'registration_nonce':
                        self.s.nonce = old[field]
                    self.s.deposit()
                    with self.assertRaises(ValueError):
                        self.bind()
                    self.assertEqual(self.s.posts, 0)

    def test_incomplete_evidence_or_recoverable_normal_material_blocks_cold(self):
        self.s.deposit()
        j = next(j for j in self.s.old_jobs['jobs'] if j['name'].startswith('slot01 / Receive'))
        part = next(a for a in self.s.assets if a['id'] == 1703)
        for obj, diff in (
            (self.s.old_run, {'head_sha': '1'*40}), (self.s.old_run['head_commit'], {'tree_id':'0'*40}),
            (self.s.rescue_jobs['jobs'][1], {'conclusion':'failure'}), (self.s.saved, {'run_attempt':2}),
            (self.s.old_jobs, {'total_count':17}), (j['steps'][0], {'conclusion':'success'}),
            (self.s.old_artifacts[0], {'size_in_bytes':1}), (self.s.old_artifacts[0]['workflow_run'], {'id':4}),
            (part, {'digest':'sha256:'+'8'*64}), (part, {'state':'starter'}), (part, {'id':8400}),
            (part, {'name':'different'})):
            with self.subTest(diff=diff), patch.dict(obj, diff), self.assertRaises(ValueError):
                self.bind()
        for prefix in (f'r209-{prior.RUN}-', f'bare-personal-209-{prior.RUN}-', f'bare-personal-209-terminal-{prior.RUN}-'):
            self.s.cache_key = prefix
            with self.assertRaisesRegex(ValueError,'cache'):
                self.bind()
            self.s.cache_key = None
            self.s.assets.append(dict(id=1850, name=prefix+'manifest'))
            with self.assertRaisesRegex(ValueError,'another private output'):
                self.bind()
            self.s.assets.pop()
        self.s.old_artifacts.clear()
        with self.assertRaisesRegex(ValueError, 'before expiry'):
            self.bind()
        self.assertEqual(self.s.posts, 0)
        self.now = owner.instant('2026-11-30T07:00:00Z')
        self.assertIn('claim', self.bind())

    def test_selector_rejects_old_checkpoint_as_parent(self):
        for invalid in (dict(prior.SELECTOR, origin_run=failure.RUN), dict(prior.SELECTOR, ordinal=2),
                        dict(prior.SELECTOR, manifest_id=1500), dict(prior.SELECTOR, origin_run=str(prior.RUN))):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                cold.parse_selector(json.dumps(invalid))
