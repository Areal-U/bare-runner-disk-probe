"""Regress the cold dispatch boundary and release-independent restore marker."""
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())
import campaign
import depot_marker


class Campaign(unittest.TestCase):
    def test_only_fresh_release_and_separate_review_branch(self):
        for mode, ref in campaign.REFS.items():
            env = dict(GITHUB_REF=ref, GITHUB_WORKFLOW_REF=f'{campaign.bridge.REPO}/{campaign.WORKFLOW}@{ref}',
                       GITHUB_REPOSITORY=campaign.bridge.REPO, GITHUB_ACTOR='Areal-U',
                       GITHUB_SHA='b'*40, GITHUB_RUN_ATTEMPT='1', GITHUB_EVENT_NAME='workflow_dispatch',
                       BARE_GENERATION='2.0.10')
            event = dict(repository=dict(id=1450926240, full_name=campaign.bridge.REPO),
                         sender=dict(id=292261483, login='Areal-U'), inputs=dict(mode=mode))
            if mode == 'verify-checkpoint':
                with self.assertRaises(ValueError):
                    campaign.dispatch(env, event)
                event['inputs'].update(resume=json.dumps(campaign.recovery.SELECTOR), owner_alias_sha='a'*64)
            self.assertEqual(campaign.dispatch(env, event), mode)
            for changes in ({'BARE_GENERATION':'2.0.9'}, {'GITHUB_ACTOR':'other'}, {'R28_PARENT_RUN':'46480377137'},
                            {'R209_MODE':'different mode'}, {'GITHUB_RUN_ATTEMPT':'2'}, {'R28_HEAD_SHA':'c'*40}):
                with self.subTest(mode=mode, changes=changes), self.assertRaises(ValueError):
                    campaign.dispatch(env | changes, event)
            for selector in (
                    {'kind':'precompile-cold', 'origin_run':45996971462},
                    {'kind':'unpublished-checkpoint-cold', 'origin_run':46092059335},
                    {'kind':'preserved-checkpoint-cold', 'origin_run':46174169378},
                    {'origin_run':46321411129, 'ordinal':1, 'manifest_id':810715359,
                     'manifest_sha':'0bfd26b76084fe562202b180d13f613bbff7ea669f4e45c771cadb967ba1743c'},
                    {'origin_run':46391299493, 'ordinal':2, 'manifest_id':812623332,
                     'manifest_sha':'a3c650424b27d56ed13733d33d271a76e5001b029ddebea15b53f598adc811c3'},
                    {'origin_run':46480377137, 'ordinal':6, 'manifest_id':816113320,
                     'manifest_sha':'ad3e5dd3f540b8e96c4fb74c523a1dac2a93131c9d4871691e212542a1b91539'}):
                with self.subTest(mode=mode, old_run=selector['origin_run']), self.assertRaises(ValueError):
                    campaign.dispatch(env, event | {'inputs':dict(mode=mode, resume=json.dumps(selector))})
            if mode == 'verify-inputs':
                with self.assertRaises(ValueError):
                    campaign.dispatch(env, event | {'inputs':dict(mode=mode, ticket_id='123')})

    def test_two_hook_run_times_converge_before_record_and_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sub = root / 'third_party/depot_tools'
            sub.mkdir(parents=True)
            hook = sub / depot_marker.HOOK
            hook.write_bytes(b'fixture for pinned hook')
            marker = sub / '.disable_auto_update'
            with patch.object(depot_marker, 'HOOK_SHA', sha256(hook.read_bytes()).hexdigest()):
                for epoch in (1780000000, 1790000000):
                    stamp = datetime.fromtimestamp(epoch)
                    marker.write_bytes(depot_marker.PREFIX + str(stamp).encode('ascii') + b'\n')
                    marker.chmod(0o644)
                    os.utime(marker, (epoch, epoch))
                    depot_marker.normalize(root)
                    self.assertEqual(marker.read_bytes(), depot_marker.CANONICAL)
                marker.write_bytes(b'unrecognized hook contents')
                with self.assertRaises(ValueError):
                    depot_marker.normalize(root)


if __name__ == '__main__':
    unittest.main()
