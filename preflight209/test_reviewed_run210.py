import unittest

import reviewed_run210 as review


class ReviewedDispatch(unittest.TestCase):
    def setUp(self):
        self.head = 'c' * 40
        self.run_id = 123
        self.branch = review.CHECKPOINT_REVIEW
        self.commit = dict(ref='refs/heads/' + self.branch, object=dict(type='commit', sha=self.head))
        self.run = dict(id=self.run_id, head_sha=self.head, head_branch=self.branch, run_attempt=1,
                        actor=dict(id=review.OWNER_ID), repository=dict(id=review.REPO_ID),
                        head_repository=dict(id=review.REPO_ID), event='workflow_dispatch', path=review.WORKFLOW,
                        display_title='Bare Personal 2.0.10 ARM64 verify-checkpoint', status='completed',
                        conclusion='success')
        base = dict(run_id=self.run_id, run_attempt=1, head_sha=self.head, status='completed')
        names = sorted(review.CHECKPOINT_JOBS)
        self.jobs = dict(total_count=3, jobs=[dict(base, id=i, name=name, conclusion=result)
                         for i, (name, result) in enumerate([(names[0], 'success'), (names[1], 'success'),
                                                             ('slot01', 'skipped')], 1)])
        self.check = next(job for job in self.jobs['jobs'] if job['name'] == 'Check the certified S1 and fixed build inputs')
        self.check['steps'] = [dict(name=review.TRANSPORT_REVIEW, status='completed', conclusion='success')]

    def verify(self):
        prefix = 'actions/runs/' + str(self.run_id)
        results = {'git/ref/heads/' + self.branch: self.commit, prefix: self.run,
                   prefix + '/attempts/1/jobs?per_page=100': self.jobs}
        review.verify_run(self.run_id, self.head, self.branch, 'verify-checkpoint',
                          review.CHECKPOINT_JOBS, results.__getitem__)

    def test_successful_review_and_only_skipped_optional_jobs(self):
        self.verify()

    def test_skipped_transport_does_not_certify_a_recovery_review(self):
        self.check['steps'][0]['conclusion'] = 'skipped'
        with self.assertRaisesRegex(ValueError, 'transfer was not verified'):
            self.verify()

    def test_skipped_or_duplicate_evidence_cannot_authorize_production(self):
        first = self.jobs['jobs'][0]
        first['conclusion'] = 'skipped'
        with self.assertRaises(ValueError):
            self.verify()
        first['conclusion'] = 'success'
        self.jobs['jobs'].append(dict(first, id=99))
        self.jobs['total_count'] += 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_reviewed_head_cannot_move_or_belong_to_another_attempt(self):
        self.commit['object']['sha'] = 'd' * 40
        with self.assertRaises(ValueError):
            self.verify()
        self.commit['object']['sha'] = self.head
        self.run['run_attempt'] = 2
        with self.assertRaises(ValueError):
            self.verify()
