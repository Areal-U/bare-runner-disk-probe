"""Exercise the normal descriptor's single cross-run input and subsequent local parent."""
import json
import os
from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import s5_recovery210 as pin
import resume_parent210 as source
from checkpoint209 import encode

with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir()):
    import recovery210_receipt
    import normal


class RecoveryParent(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inputs = dict(mode='build-apk', resume=json.dumps(pin.SELECTOR))
        e = root / 'event.json'
        e.write_bytes(encode(dict(repository=dict(id=1450926240, full_name=normal.b.REPO),
                                  sender=dict(id=292261483, login='Areal-U'), inputs=self.inputs)))
        self.current = pin.RUN + 123
        self.head = '5'*40
        self.env = dict(GITHUB_EVENT_PATH=str(e), GITHUB_REPOSITORY=normal.b.REPO, GITHUB_ACTOR='Areal-U',
                        GITHUB_REF=normal.PRODUCTION_REF, GITHUB_WORKFLOW_REF=normal.WORKFLOW,
                        GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_RUN_ATTEMPT='1', GITHUB_SHA=self.head,
                        R28_HEAD_SHA=self.head, GITHUB_RUN_ID=str(self.current), BARE_GENERATION='2.0.10',
                        R209_GENESIS=pin.GENESIS, R28_SLOT='6', R28_PARENT_RUN=str(pin.RUN),
                        R28_PARENT_MANIFEST=str(pin.MANIFEST), R28_PARENT_MANIFEST_SHA=pin.MANIFEST_SHA,
                        R28_PARENT_SHA=pin.SHA, R28_PARENT_IDENTITY=pin.IDENTITY, R28_COLLECTION_CLAIM='555')
        self.record = recovery210_receipt.expected()
        self.enterContext(patch.object(normal, 'R209', True))
        self.enterContext(patch.object(normal, 'SCHEMA', self.record['schema']))
        self.enterContext(patch.dict(os.environ, self.env))

    def test_normal_input_reads_only_the_original_but_names_outputs_for_the_receiver(self):
        api = Mock()
        raw = encode(self.record)
        assets = [dict(name=pin.STEM+'manifest.json', size=len(raw), id=pin.MANIFEST)]
        api.download.side_effect = lambda mid, size, sha, target: target.write(raw)
        with patch.object(normal.b, 'auth_api', return_value=api), patch.object(normal, 'list_private', return_value={'assets':assets}):
            m = normal.get_manifest(pin.MANIFEST, pin.MANIFEST_SHA, 5, run_id=pin.RUN)
            self.assertEqual(m, self.record)
            self.assertEqual([call.args[1:] for call in api.asset_info.call_args_list[-2:]],
                             [(name, size, digest, aid) for aid, name, size, digest in pin.PARTS])
            for run, mid, sha, ordinal in [(pin.RUN-1,pin.MANIFEST,pin.MANIFEST_SHA,5),
                                            (pin.RUN,pin.MANIFEST+1,pin.MANIFEST_SHA,5),
                                            (pin.RUN,pin.MANIFEST,'e'*64,5),
                                            (pin.RUN,pin.MANIFEST,pin.MANIFEST_SHA,2),
                                            (self.current,pin.MANIFEST,pin.MANIFEST_SHA,5)]:
                with self.subTest(run=run,mid=mid,ordinal=ordinal), self.assertRaises(ValueError):
                    normal.get_manifest(mid,sha,ordinal,run_id=run)
            self.assertEqual(api.download.call_count, 1)
            raw = encode({**m, 'parts':[{**m['parts'][0], 'id':pin.PARTS[0][0]+1}]})
            with self.assertRaises(ValueError):
                normal.get_manifest(pin.MANIFEST, pin.MANIFEST_SHA, 5, run_id=pin.RUN)
        self.assertEqual(normal.context()['key'], f'bare-personal-210-{self.current}-1-checkpoint-s6')
        self.assertEqual(normal.private_stem(), f'r210-{self.current}-a1-s06')

    def test_restore_rejects_other_attempt_head_ordinal_proof_and_parts(self):
        self.assertTrue(source.check_restore(self.env, self.record))
        for change in [dict(schema='bare-personal-209-checkpoint-v1'),dict(producer_sha=self.head),dict(attempt=2),
                       dict(run=self.current),dict(ordinal=2),dict(proof_sha='0'*64),dict(parent_sha='a'*64),
                       dict(parts=[{**self.record['parts'][0], 'id':pin.PARTS[0][0]+1}])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                source.check_restore(self.env, {**self.record, **change})
        successive = {**self.env, 'R28_SLOT':'7', 'R28_PARENT_RUN':'',
                      'R28_PARENT_SHA':'4'*64, 'R28_PARENT_IDENTITY':'6'*64}
        self.assertFalse(source.check_restore(successive, dict(run=self.current, attempt=1, ordinal=6,
                             producer_sha=self.head, sha256='4'*64, identity='6'*64)))
        with self.assertRaises(ValueError):
            source.check_restore(successive, self.record)
        with patch.dict(os.environ, successive):
            self.assertEqual(normal.parent_read_run(), self.current)

    def test_spent_consumer_is_rejected_for_initial_and_subsequent_slots(self):
        import retry210
        for ordinal in ('6','7'):
            base=dict(self.env,R28_SLOT=ordinal,R28_PARENT_RUN=str(pin.RUN) if ordinal=='6' else '')
            for change in ({'R28_COLLECTION_CLAIM':str(retry210.CLAIM)}, {'R28_COLLECTION_CLAIM':str(pin.CLAIM)},
                           {'GITHUB_RUN_ID':str(retry210.RUN)}, {'GITHUB_SHA':retry210.HEAD}):
                with self.subTest(ordinal=ordinal,change=change),self.assertRaises(ValueError):
                    source.parent_run(base|change,self.inputs)

    def test_fresh_worker_checks_saved_frontier_and_exact_restored_source_count(self):
        import segment
        src = self.root / 'chromium'
        out = src / 'out/Bare'
        state = out / '.r209'
        work = self.root / 'slot'
        src.mkdir()
        work.mkdir()
        record = work / 'parent.json'
        record.write_bytes(encode(self.record))
        valid_proof = dict(before=pin.FRONTIER_BEFORE, remaining=pin.REMAINING, retained={'tree':'retained'})
        with ExitStack() as mocks:
            for name, path in [('SRC',src),('OUT',out),('STATE',state),('WORK',work)]:
                mocks.enter_context(patch.object(segment, name, path))
            mocks.enter_context(patch.object(segment.Path, 'cwd', return_value=src))
            mocks.enter_context(patch.object(segment.depot_marker, 'normalize'))
            mocks.enter_context(patch.object(segment, 'adjust_git_inputs', return_value={}))
            check = mocks.enter_context(patch.object(segment, 'check_archive', return_value={**valid_proof,'remaining':123}))
            extract = mocks.enter_context(patch.object(segment.subprocess, 'run'))
            with self.assertRaisesRegex(ValueError, 'admitted APK frontier'):
                segment.prepare(record)
            extract.assert_not_called()
            check.return_value = valid_proof

            def extracted(*args, **kwargs):
                state.mkdir(parents=True)
                (state/'git-heads.json').write_bytes(encode({}))
            extract.side_effect = extracted
            (work/'parent.tar.zst').touch()
            mocks.enter_context(patch.object(segment.retained209, 'source_rows', return_value=[]))
            mocks.enter_context(patch.object(segment.retained209, 'content', return_value='retained'))
            mocks.enter_context(patch.object(segment.input_state, 'restore', return_value={'restored':pin.INPUT_COUNT-1,'skipped':0}))
            with self.assertRaisesRegex(ValueError, 'source input count differs'):
                segment.prepare(record)


if __name__ == '__main__':
    unittest.main()
