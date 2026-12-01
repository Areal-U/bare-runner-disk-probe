"""Exercise the real lease gate for both retained parents and subsequent intervals."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir(), BARE_GENERATION='2.0.9'):
    import apt_input_lease as lease
    import s1_209_parent as s1
    import s2_209_parent as s2
    import s6_209_parent as s6


class CheckpointLeaseScope(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.event_path = self.directory / 'event.json'
        self.head = subprocess.check_output(['git','-C',str(s1.ROOT),'rev-parse','HEAD'], text=True).strip()

    def select(self, parent, mode='build-apk'):
        ref = lease.REFS[mode]
        event = dict(inputs=dict(mode=mode,resume=json.dumps(parent.SELECTOR)),
                     repository=dict(id=1450926240),sender=dict(id=292261483,login='Areal-U'))
        self.event_path.write_text(json.dumps(event))
        return dict(GITHUB_EVENT_PATH=str(self.event_path),GITHUB_REPOSITORY=lease.b.REPO,
                    GITHUB_ACTOR='Areal-U',GITHUB_REF=ref,
                    GITHUB_WORKFLOW_REF=f'{lease.b.REPO}/.github/workflows/bare-checkpoint-transfer.yml@{ref}',
                    BARE_GENERATION='2.0.9',GITHUB_EVENT_NAME='workflow_dispatch',GITHUB_RUN_ATTEMPT='1',
                    GITHUB_RUN_ID='123456789',GITHUB_SHA=self.head,R28_HEAD_SHA=self.head,R209_GENESIS=parent.GENESIS,
                    R28_SLOT=str(parent.ORDINAL+1),R28_PARENT_RUN=str(parent.RUN),
                    R28_PARENT_MANIFEST=str(parent.MANIFEST),R28_PARENT_MANIFEST_SHA=parent.MANIFEST_SHA,
                    R28_PARENT_SHA=parent.SHA,R28_PARENT_IDENTITY=parent.IDENTITY)

    def test_exact_both_modes_without_mocking_checkout(self):
        for parent in (s1,s2,s6):
            for mode in ('build-apk','verify-checkpoint'):
                with self.subTest(parent=parent.RUN,mode=mode):
                    actual = lease.scope(mode,self.select(parent,mode))
                    self.assertEqual((actual['ordinal'],actual['parent_manifest'],actual['parent_sha']),
                                     (parent.ORDINAL+1,parent.MANIFEST,parent.SHA))

    def test_reject_replaced_parent_and_execution(self):
        env = self.select(s2)
        for key,value in dict(R28_PARENT_RUN=str(s1.RUN),R28_SLOT='2',R28_PARENT_MANIFEST=str(s1.MANIFEST),
                              R28_PARENT_MANIFEST_SHA='0'*64,R28_PARENT_SHA=s1.SHA,R28_PARENT_IDENTITY=s1.IDENTITY,
                              GITHUB_RUN_ATTEMPT='2',GITHUB_SHA='0'*40,R28_HEAD_SHA='0'*40,
                              GITHUB_ACTOR='other',GITHUB_REF='refs/heads/main',R209_GENESIS='0'*64).items():
            with self.subTest(key=key),self.assertRaises(ValueError):
                lease.scope('build-apk',{**env,key:value})

    def test_reject_selector_changes_even_for_same_origin(self):
        for key,value in dict(ordinal=1,manifest_id=1,manifest_sha='0'*64,origin_run=12).items():
            env = self.select(s2)
            event=json.loads(self.event_path.read_bytes())
            event['inputs']['resume']=json.dumps({**s2.SELECTOR,key:value})
            self.event_path.write_text(json.dumps(event))
            with self.subTest(key=key),self.assertRaises(ValueError):lease.scope('build-apk',env)

    def test_same_run_followup_and_no_trial_or_cross_run_followup(self):
        env=self.select(s2)
        env.update(R28_SLOT='4',R28_PARENT_RUN='',R28_PARENT_MANIFEST='123456',R28_PARENT_MANIFEST_SHA='1'*64,
                   R28_PARENT_SHA='2'*64,R28_PARENT_IDENTITY='3'*64)
        self.assertEqual(lease.scope('build-apk',env)['ordinal'],4)
        with self.assertRaises(ValueError):lease.scope('build-apk',{**env,'R28_PARENT_RUN':str(s2.RUN)})
        trial=self.select(s2,'verify-checkpoint')
        trial.update({k:v for k,v in env.items() if k.startswith('R28_PARENT') or k=='R28_SLOT'})
        with self.assertRaises(ValueError):lease.scope('verify-checkpoint',trial)


if __name__ == '__main__':unittest.main()
