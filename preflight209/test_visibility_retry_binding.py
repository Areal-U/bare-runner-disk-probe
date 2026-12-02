"""Check the optional job against its producing and consuming workflow steps."""
import ast
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir()):
    import visibility_retry210 as retry


def evaluate(condition, fields):
    expression = condition.removeprefix('${{').removesuffix('}}').strip()
    expression = expression.replace('!cancelled()', repr(not fields['cancelled']))
    expression = expression.replace('&&', ' and ').replace('||', ' or ')
    expression = re.sub(r'(?:steps|needs)\.[\w.-]+', lambda m: repr(fields[m[0]]), expression)

    def value(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = value(node.left), value(node.comparators[0])
            if isinstance(node.ops[0], ast.Eq):
                return left == right
            if isinstance(node.ops[0], ast.NotEq):
                return left != right
        if isinstance(node, ast.BoolOp):
            result = value(node.values[0])
            for other in node.values[1:]:
                if isinstance(node.op, ast.And):
                    result = result and value(other)
                else:
                    result = result or value(other)
            return result
        raise ValueError('Unsupported workflow condition')

    return value(ast.parse('(' + expression + ')', mode='eval').body)


class SlotConditions(unittest.TestCase):
    def setUp(self):
        workflow = Path(__file__).resolve().parents[1] / '.github/workflows/bare-personal209-slot.yml'
        jobs = yaml.safe_load(workflow.read_text())['jobs']
        self.retry = jobs['visibility-retry']
        self.cert = jobs['certify']
        self.fields = {'cancelled': False, 'needs.lease.result': 'success', 'needs.compile-probe.result': 'success',
                       'needs.draft-publisher.result': 'success', 'needs.visibility-retry.result': 'skipped',
                       'needs.deliver-cached-apk.result': 'skipped', 'needs.compile-probe.outputs.kind': 'checkpoint',
                       'needs.draft-publisher.outputs.peer_status': 'candidate',
                       'needs.draft-publisher.outputs.recovery_status': 'verified',
                       'needs.draft-publisher.outputs.visibility_retry': '',
                       'needs.draft-publisher.outputs.checkpoint_advanced': 'true',
                       'needs.draft-publisher.outputs.private_readback_verified': 'true',
                       'steps.rechecked.outputs.verified': ''}

    def assert_path(self, retry_job, cert_job, **changes):
        fields = self.fields | changes
        self.assertEqual(evaluate(self.retry['if'], fields), retry_job)
        self.assertEqual(evaluate(self.cert['if'], fields), cert_job)

    def test_ordinary_checkpoint_and_terminal_do_not_add_a_runner(self):
        self.assertEqual(set(self.cert['needs']), {j for j in ('lease','compile-probe','draft-publisher',
                                                               'visibility-retry','deliver-cached-apk')})
        self.assertEqual(set(self.retry['needs']), {'lease','compile-probe','draft-publisher'})
        self.assertEqual(self.retry['permissions'], {'contents':'write','actions':'read'})
        self.assertEqual(self.cert['permissions'], {'contents':'read','actions':'read'})
        self.assert_path(False, True)
        for cached in ('skipped','success'):
            self.assert_path(False, True, **{'needs.compile-probe.outputs.kind':'apk',
                             'needs.draft-publisher.outputs.peer_status':'apk','needs.deliver-cached-apk.result':cached})
        certificate = next(s for s in self.cert['steps'] if s.get('id') == 'cert')
        for flag in ('READBACK','ADVANCED'):
            self.assertEqual(evaluate(certificate['env'][flag], self.fields), 'true')

    def test_only_confirmed_rate_limit_can_schedule_and_supply_a_certificate(self):
        self.fields.update({'needs.draft-publisher.outputs.recovery_status':'manifest_present_visibility_pending',
                            'needs.draft-publisher.outputs.checkpoint_advanced':'false',
                            'needs.draft-publisher.outputs.private_readback_verified':'false'})
        self.assert_path(False, True)  # The original certificate runs and rejects both false inputs.
        certificate = next(s for s in self.cert['steps'] if s.get('id') == 'cert')
        recheck = next(s for s in self.cert['steps'] if s.get('id') == 'rechecked')
        self.assertFalse(evaluate(recheck['if'], self.fields))
        for flag in ('READBACK','ADVANCED'):
            self.assertEqual(evaluate(certificate['env'][flag], self.fields), 'false')
        self.fields['needs.draft-publisher.outputs.visibility_retry'] = 'needs-bound receipt'
        self.assert_path(True, True, **{'needs.visibility-retry.result':'success'})
        self.assertTrue(evaluate(recheck['if'], self.fields | {'needs.visibility-retry.result':'success'}))
        for flag in ('READBACK','ADVANCED'):
            self.assertEqual(evaluate(certificate['env'][flag], self.fields | {'steps.rechecked.outputs.verified':'true'}), 'true')
        self.assert_path(True, False, **{'needs.visibility-retry.result':'failure'})
        for job in ('lease','compile-probe','draft-publisher'):
            self.assert_path(False, False, **{'needs.'+job+'.result':'failure'})
        self.assert_path(False, False, cancelled=True)
        self.assert_path(False, True, **{'needs.draft-publisher.outputs.recovery_status':'partial_private_parts'})
        self.assert_path(False, False, **{'needs.draft-publisher.outputs.visibility_retry':'',
                                         'needs.deliver-cached-apk.result':'failure'})


class BoundReceipt(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000
        self.enterContext(patch.object(retry.time, 'time', side_effect=lambda: self.now))
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        event = temp / 'event.json'
        event.write_text('{"inputs":{"resume":""}}')
        self.env = {'GITHUB_EVENT_PATH':str(event), 'GITHUB_JOB':'visibility-retry', 'R209_GENESIS':'a'*64,
                    'R28_COLLECTION_CLAIM':'70', 'R210_MANIFEST':'80', 'R210_HEADROOM':'true',
                    'R209_LATEST_START':str(self.now + 6000),
                    'R28_STORAGE_UNTIL':str(self.now + 45*86400)}
        self.ctx = dict(key='bare-personal-210-321-1-checkpoint-s1', run=321, attempt=1, ordinal=1, producer_sha='e'*40)
        self.api = Mock(API='api.github.com', BASE='/repos/'+retry.owner.REPO)
        self.api.anonymous_status.return_value = None
        self.enterContext(patch.object(retry.normal, 'context', return_value=self.ctx))
        self.enterContext(patch.object(retry.normal, 'private_stem', return_value='r210-321-a1-s01'))
        self.prefix = 'r210-321-a1-s01-'
        def digest(raw):
            return hashlib.sha256(raw).hexdigest()
        parts = [b'one part', b'another independent part']
        self.archive = b''.join(parts)
        self.manifest = dict(self.ctx, format='tar.zst', identity='f'*64, next_has_headroom=True, bytes=len(self.archive),
                             sha256=digest(self.archive), parts=[dict(id=aid, bytes=len(raw), sha256=digest(raw))
                                                               for aid, raw in enumerate(parts, 81)])
        lease = retry.owner.holder_fields(self.ctx['producer_sha'], self.env['R209_GENESIS'], 321, 67, '5'*64,
                                          66, '6'*64, 'fixture-receipt')
        self.raw = {70:retry.encode(lease), 80:retry.encode(self.manifest), 81:parts[0], 82:parts[1]}
        candidate = dict(context=self.ctx, claim=70, manifest=80, manifest_sha=digest(self.raw[80]),
                         archive_sha=self.manifest['sha256'], identity=self.manifest['identity'], headroom=True,
                         retry_at=self.now-10, assets=[[aid,len(self.raw[aid]),digest(self.raw[aid])] for aid in (80,81,82)])
        self.env.update(R210_PENDING=json.dumps(candidate), R210_MANIFEST_SHA=candidate['manifest_sha'],
                        R210_ARCHIVE_SHA=candidate['archive_sha'], R210_IDENTITY=candidate['identity'])
        self.enterContext(patch.dict(os.environ, self.env))
        tag = 'untagged-' + 'b'*20
        self.rows = []
        for aid, name in [(70, retry.owner.CLAIM), (80,self.prefix+'manifest.json'),
                          (81,self.prefix+'p00'), (82,self.prefix+'p01')]:
            self.rows.append(dict(id=aid, name=name, size=len(self.raw[aid]), state='uploaded',
                             digest='sha256:'+digest(self.raw[aid]), uploader=dict(id=41898282, login='github-actions[bot]'),
                             created_at='fixture', updated_at='fixture', browser_download_url=
                             f'https://github.com/{retry.owner.REPO}/releases/download/{tag}/{name}'))
        self.release = dict(id=retry.owner.RELEASE_ID, author=retry.owner.OWNER, draft=True, published_at=None,
                            created_at='fixture', target_commitish='main', name='private', tag_name=tag, url='fixture',
                            html_url=f'https://github.com/{retry.owner.REPO}/releases/tag/{tag}', assets=self.rows)
        self.api.draft.return_value = self.release
        self.enterContext(patch.object(retry.normal, 'R209', True))
        self.api.asset_info.side_effect = lambda rel,name,size,sha,aid: next(
            a for a in rel['assets'] if (a['id'],a['name'],a['size'],a['digest']) == (aid,name,size,'sha256:'+sha))
        self.api.download.side_effect = lambda aid,size,sha,dest: dest.write(self.raw[aid])
        self.get_manifest = self.enterContext(patch.object(retry.normal, 'get_manifest', return_value=self.manifest))
        self.jobs = []
        def stamp(offset):
            return datetime.fromtimestamp(self.now+offset, timezone.utc).isoformat().replace('+00:00','Z')
        for aid,label,step in [(501,'Compile APK slot 1',retry.WORK_STEP),(502,'Receive private checkpoint slot 1',retry.PUBLISH_STEP),
                               (503,'Recheck private checkpoint slot 1',retry.CHECK_STEP)]:
            state = dict(status='completed',conclusion='success') if aid != 503 else dict(status='in_progress',conclusion=None)
            self.jobs.append(dict(id=aid, name='slot01 / '+label, run_id=321, run_attempt=1, head_branch=retry.owner.BRANCH,
                                  head_sha=self.ctx['producer_sha'], started_at=stamp(-30), completed_at=stamp(1),
                                  steps=[dict(name=step,started_at=stamp(-20),completed_at=stamp(1),**state)], **state))
        self.api.metadata.return_value = dict(total_count=3,jobs=self.jobs)

    def produce(self):
        return retry.verify(self.api, self.env)

    def complete(self):
        self.env['GITHUB_JOB'] = 'certify'
        self.jobs[-1].update(status='completed', conclusion='success')
        self.jobs[-1]['steps'][0].update(status='completed', conclusion='success')
        self.now += 2

    def test_whole_receipt_accepted_in_readonly_certifier(self):
        proof = self.produce()
        self.assertEqual([c.args[0] for c in self.api.download.call_args_list], [70,81,82,70])
        self.assertEqual(self.api.anonymous_status.call_count, 6)
        self.assertEqual(self.api.draft.call_count, 2)
        self.complete()
        self.api.reset_mock()
        retry.verify(self.api, self.env, receipt=proof)
        self.api.metadata.assert_called_once()
        self.api.draft.assert_not_called()
        self.api.download.assert_not_called()
        self.api.anonymous_status.assert_not_called()

    def test_publisher_binds_verified_manifest_parts_only_for_a_real_rate_limit(self):
        candidate = json.loads(self.env['R210_PENDING'])
        observations = {aid:dict(bytes=size, sha256=sha, authenticated='verified', direct='404', api='404')
                        for aid, size, sha in candidate['assets']}
        for reason in ('verified', 'timeout', 'limited'):
            observed = deepcopy(observations)
            if reason != 'verified':
                observed[81]['api'] = 'not_probed'
                observed[82]['api'] = 'not_probed'
            if reason == 'limited':
                observed[81].update(api='rate_limited', retry_at=candidate['retry_at'])
            outputs = {}
            with self.subTest(reason=reason), patch.object(retry.normal, 'slot', return_value=1), \
                    patch.object(retry.normal.b, 'auth_api', return_value=self.api), \
                    patch.object(retry.normal, 'visibility', return_value=(reason == 'verified', observed)), \
                    patch.object(retry.normal.b, 'output', side_effect=outputs.update):
                retry.normal.verify_outputs(80, candidate['manifest_sha'], self.now+60)
                self.assertEqual(outputs['private_readback_verified'], str(reason == 'verified').lower())
                self.assertEqual(outputs['checkpoint_advanced'], outputs['private_readback_verified'])
                if reason == 'limited':
                    self.assertEqual(json.loads(outputs['visibility_retry']), candidate)
                else:
                    self.assertNotIn('visibility_retry', outputs)

    def test_wrong_job_changed_part_and_incomplete_or_stale_observations_refused(self):
        original = self.produce()
        self.complete()
        for mode in ('job','asset','missing','before-reset','after-step','unbound-snapshot','stale'):
            with self.subTest(mode=mode):
                proof = deepcopy(original)
                if mode == 'job':
                    proof['binding']['jobs'][1] += 1
                elif mode == 'asset':
                    proof['binding']['subject']['assets'][1][2] = '1'*64
                elif mode == 'missing':
                    del proof['observations']['82/api']
                elif mode == 'before-reset':
                    proof['observations']['80/api'] -= 12
                elif mode == 'after-step':
                    proof['observations']['80/api'] += 2
                elif mode == 'unbound-snapshot':
                    proof['snapshot'] = 'invalid'
                else:
                    self.now += 601
                with self.assertRaises(ValueError):
                    retry.verify(self.api, self.env, receipt=proof)

    def test_wrong_draft_link_or_changed_snapshot_never_produces_a_receipt(self):
        with patch.dict(self.rows[2], browser_download_url=self.rows[2]['browser_download_url'].replace('untagged-', 'other-')):
            with self.assertRaisesRegex(ValueError, 'direct URL'):
                self.produce()
        changed = deepcopy(self.release)
        changed['assets'][2]['updated_at'] = 'after'
        self.api.draft.side_effect = [self.release, changed]
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.produce()

    def test_wrong_claim_merged_archive_or_expired_owner_window_is_refused(self):
        old = self.raw[70]
        self.raw[70] = retry.encode(json.loads(old) | {'origin_run':322})
        with self.assertRaisesRegex(ValueError, 'claim'):
            self.produce()
        self.raw[70] = old
        with patch.dict(self.raw, {81:b'bad data'}), self.assertRaisesRegex(ValueError, 'archive'):
            self.produce()
        for field in ('R209_LATEST_START', 'R28_STORAGE_UNTIL'):
            with patch.dict(self.env, {field:str(self.now-1)}), self.assertRaisesRegex(ValueError, 'window'):
                self.produce()
