"""Exercise quota recovery using the provider's observation shapes and a virtual clock."""
from collections import Counter
import hashlib
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir()):
    import visibility_retry210 as retry


class VisibilityRetry(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.reset = self.now + 180
        self.deadline = self.now + 1200
        self.enterContext(patch.object(retry.time, 'time', side_effect=lambda: self.now))
        self.enterContext(patch.object(retry.time, 'monotonic', side_effect=lambda: self.now))
        self.enterContext(patch.object(retry.time, 'sleep', side_effect=self.advance))
        self.api = Mock(API='api.github.com', BASE='/repos/'+retry.normal.b.REPO)
        self.rows = []
        self.endpoints = {}
        for aid, name in [(11, 'manifest.json'), (23, 'p00'), (37, 'p01')]:
            path = f'/{retry.normal.b.REPO}/releases/download/test/{name}'
            self.rows.append(dict(id=aid, name=name, size=aid*10, state='uploaded', digest='sha256:'+'a'*64,
                                  browser_download_url='https://github.com'+path))
            self.endpoints['github.com', path, 'direct'] = f'{aid}/direct'
            self.endpoints[self.api.API, f'{self.api.BASE}/releases/assets/{aid}', 'api'] = f'{aid}/api'
        self.observations = {row['id']: dict(id=row['id'], bytes=row['size'], sha256='a'*64,
                                             authenticated='verified', direct='404', api='not_probed')
                             for row in self.rows}
        self.observations[11]['api'] = '404'
        self.observations[23].update(api='rate_limited', retry_at=self.reset)
        self.calls = []
        self.api.anonymous_status.side_effect = self.observe

    def advance(self, seconds):
        self.now += seconds

    def observe(self, host, path, route):
        self.calls.append((self.endpoints[host, path, route], self.now))
        return None  # The pinned HTTP classifier returns None only for a nonredirecting 404.

    def probe(self):
        return retry.probe(self.api, self.rows, self.reset, self.deadline)

    def test_provider_reset_allows_retry_with_unprobed_remaining_parts(self):
        self.assertEqual(retry.pending_reset(self.observations), self.reset)
        self.observations[23] = dict(self.observations[11], id=23)
        self.assertIsNone(retry.pending_reset(self.observations))
        self.observations[37]['api'] = '404'
        self.assertIsNone(retry.pending_reset(self.observations))

    def test_unverified_or_unexpected_observation_never_schedules_retry(self):
        cases = [(11, 'authenticated', 'not_probed'), (11, 'direct', 'not_probed'), (37, 'direct', '302'),
                 (11, 'api', '200'), (37, 'api', 'ambiguous'), (23, 'retry_at', True),
                 (23, 'retry_at', -1), (23, 'retry_at', str(self.reset))]
        for aid, field, invalid in cases:
            with self.subTest(aid=aid, field=field, invalid=invalid), patch.dict(self.observations[aid], {field: invalid}):
                self.assertIsNone(retry.pending_reset(self.observations))
        del self.observations[23]['retry_at']
        self.assertIsNone(retry.pending_reset(self.observations))

    def test_probe_rechecks_manifest_and_both_parts_after_provider_reset(self):
        stamps = self.probe()
        self.assertEqual(set(stamps), set(self.endpoints.values()))
        self.assertEqual(Counter(key for key, _ in self.calls), Counter(self.endpoints.values()))
        for key, observed in self.calls:
            self.assertGreaterEqual(observed, self.reset)
            self.assertEqual(stamps[key], observed)
        self.api.download.assert_not_called()

    def test_deadline_prevents_observations_when_reset_is_too_late(self):
        for deadline in (self.now-1, self.reset, self.reset+1):
            with self.subTest(deadline=deadline), self.assertRaises(ValueError):
                retry.probe(self.api, self.rows, self.reset, deadline)
        self.api.anonymous_status.assert_not_called()

    def test_repeated_quota_cannot_certify_incomplete_routes(self):
        def limit(host, path, route):
            self.observe(host, path, route)
            return self.deadline+300 if route == 'api' else None

        self.api.anonymous_status.side_effect = limit
        with self.assertRaises(ValueError):
            self.probe()
        self.assertLess(self.now, self.deadline)

    def test_public_or_ambiguous_result_on_last_part_refuses_certificate(self):
        def ambiguous(host, path, route):
            self.observe(host, path, route)
            if self.endpoints[host, path, route] == '37/api':
                raise ValueError('indeterminate anonymous status')

        self.api.anonymous_status.side_effect = ambiguous
        with self.assertRaises(ValueError):
            self.probe()
        self.assertIn('37/api', {key for key, _ in self.calls})

    def test_stale_direct_observations_require_a_new_404(self):
        api_times = []

        def limited_once(host, path, route):
            self.observe(host, path, route)
            if self.endpoints[host, path, route] == '11/api':
                api_times.append(self.now)
                if len(api_times) == 1:
                    return self.now+80

        self.api.anonymous_status.side_effect = limited_once
        stamps = self.probe()
        self.assertEqual(api_times, [self.reset, self.reset+80])
        self.assertEqual(set(stamps), set(self.endpoints.values()))
        self.assertLessEqual(max(stamps.values())-min(stamps.values()), 60)
        for aid in self.observations:
            self.assertEqual([when for key, when in self.calls if key == f'{aid}/direct'], api_times)

    def test_nonconverging_routes_cannot_form_a_fresh_certificate(self):
        def slow(host, path, route):
            self.advance(70)
            self.observe(host, path, route)

        self.api.anonymous_status.side_effect = slow
        with self.assertRaises(ValueError):
            self.probe()
        self.assertLessEqual(self.now, self.deadline)

    def test_authenticated_multipart_read_checks_combined_order_and_length(self):
        parts = {23: b'first block', 37: b'second longer block'}
        combined = b''.join(parts.values())
        manifest = dict(bytes=len(combined), sha256=hashlib.sha256(combined).hexdigest(),
                        parts=[dict(id=aid, bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
                               for aid, body in parts.items()])

        def download(aid, size, digest, sink):
            self.assertEqual((size, digest), (len(parts[aid]), hashlib.sha256(parts[aid]).hexdigest()))
            sink.write(parts[aid])

        self.api.download.side_effect = download
        retry.full_read(self.api, manifest)
        self.assertEqual([c.args[0] for c in self.api.download.call_args_list], list(parts))
        for changed in [dict(bytes=len(combined)-1), dict(sha256='0'*64), dict(parts=list(reversed(manifest['parts'])))]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                retry.full_read(self.api, manifest | changed)


class PhysicalJobs(unittest.TestCase):
    def setUp(self):
        self.ctx = dict(run=4567, attempt=1, ordinal=2, producer_sha='d'*40)
        self.api = Mock(BASE='/repos/'+retry.normal.b.REPO)
        self.jobs = []
        # A recovery's physical slot01 can process logical ordinal 2.
        for aid, name, step, done in [(91, 'Compile APK slot 2', retry.WORK_STEP, True),
                                      (97, 'Receive private checkpoint slot 2', retry.PUBLISH_STEP, True),
                                      (103, 'Recheck private checkpoint slot 2', retry.CHECK_STEP, False)]:
            state = dict(status='completed', conclusion='success') if done else dict(status='in_progress', conclusion=None)
            self.jobs.append(dict(id=aid, name='slot01 / '+name, run_id=self.ctx['run'], run_attempt=1,
                                  head_branch=retry.owner.BRANCH, head_sha=self.ctx['producer_sha'],
                                  steps=[dict(name=step, **state)], **state))
        self.page = dict(total_count=3, jobs=self.jobs)
        self.api.metadata.return_value = self.page

    def lookup(self, **kwargs):
        return retry.source_jobs(self.api, self.ctx, 79, **kwargs)

    def test_running_and_completed_retry_bind_the_same_physical_run(self):
        self.assertEqual([job['id'] for job in self.lookup()], [91, 97, 103])
        self.api.metadata.assert_called_once_with(f'{self.api.BASE}/actions/runs/4567/attempts/1/jobs?per_page=100')
        with self.assertRaises(ValueError):
            self.lookup(completed=True)
        self.jobs[-1].update(status='completed', conclusion='success')
        self.jobs[-1]['steps'][0].update(status='completed', conclusion='success')
        self.assertEqual([job['id'] for job in self.lookup(completed=True)], [91, 97, 103])
        with self.assertRaises(ValueError):
            self.lookup()
        with patch.dict(self.jobs[-1]['steps'][0], conclusion='skipped'), self.assertRaises(ValueError):
            self.lookup(completed=True)

    def test_wrong_job_step_run_attempt_head_or_invocation_cannot_supply_source(self):
        for job in self.jobs:
            for change in [dict(run_id=89), dict(run_attempt=2), dict(head_sha='1'*40), dict(head_branch='main'),
                           dict(name=job['name'].replace('slot01 /', 'slot04 /')),
                           dict(name=job['name'].replace('slot 2', 'slot 1'))]:
                with self.subTest(job=job['id'], change=change), patch.dict(job, change), self.assertRaises(ValueError):
                    self.lookup()
        for source in self.jobs[:2]:
            for change in [dict(conclusion='failure'), dict(steps=[]), dict(steps=source['steps']*2)]:
                with self.subTest(job=source['id'], change=change), patch.dict(source, change), self.assertRaises(ValueError):
                    self.lookup()

    def test_inventory_must_be_complete_and_job_names_and_ids_unique(self):
        duplicate_name = dict(self.jobs[1], id=109)
        duplicate_id = dict(self.jobs[1], name='other job')
        for page in [dict(total_count=4), dict(jobs=self.jobs[:2], total_count=2),
                     dict(jobs=[*self.jobs, duplicate_name], total_count=4),
                     dict(jobs=[*self.jobs, duplicate_id], total_count=4)]:
            with self.subTest(page=page), patch.dict(self.page, page), self.assertRaises(ValueError):
                self.lookup()
        for invalid_claim in (0, -1, True, '79'):
            with self.subTest(claim=invalid_claim), self.assertRaises(ValueError):
                retry.source_jobs(self.api, self.ctx, invalid_claim)
