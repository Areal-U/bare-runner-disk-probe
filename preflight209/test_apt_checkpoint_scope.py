"""Verify scopes for cold production, same-run later slots and the unclaimed inputs trial."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir()):
    import apt_input_lease as lease


class InputLeaseScope(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.event = self.root / 'event.json'
        self.head = subprocess.check_output(['git','-C',str(lease.HERE),'rev-parse','HEAD'],text=True).strip()
        self.genesis = hashlib.sha256((lease.HERE/'upstream-lock.json').read_bytes()).hexdigest()

    def select(self, mode='build-apk', **inputs):
        ref = lease.REFS[mode]
        self.event.write_text(json.dumps(dict(inputs=dict(mode=mode,**inputs),
            repository=dict(id=1450926240,full_name=lease.b.REPO),sender=dict(id=292261483,login='Areal-U'))))
        return dict(GITHUB_EVENT_PATH=str(self.event),GITHUB_REPOSITORY=lease.b.REPO,
            GITHUB_ACTOR='Areal-U',GITHUB_REF=ref,
            GITHUB_WORKFLOW_REF=f'{lease.b.REPO}/.github/workflows/bare-checkpoint-transfer.yml@{ref}',
            BARE_GENERATION='2.0.10',GITHUB_EVENT_NAME='workflow_dispatch',GITHUB_RUN_ATTEMPT='1',
            GITHUB_RUN_ID='123456789',GITHUB_SHA=self.head,R28_HEAD_SHA=self.head,R209_GENESIS=self.genesis,
            R28_SLOT='1',R28_PARENT_RUN='',R28_PARENT_MANIFEST='',R28_PARENT_MANIFEST_SHA='',
            R28_PARENT_SHA=self.genesis,R28_PARENT_IDENTITY=self.genesis)

    def test_cold(self):
        env = self.select()
        self.assertEqual(lease.scope('build-apk',env)['parent_sha'],self.genesis)
        for key,value in dict(R28_PARENT_RUN='46480377137', R28_SLOT='6', R28_PARENT_MANIFEST='816113320',
                              R28_PARENT_MANIFEST_SHA='1'*64, R28_PARENT_SHA='1'*64, R28_PARENT_IDENTITY='2'*64,
                              GITHUB_RUN_ATTEMPT='2', BARE_GENERATION='2.0.9', GITHUB_SHA='1'*40,
                              R28_HEAD_SHA='2'*40, GITHUB_ACTOR='other', GITHUB_REF='refs/heads/main',
                              R209_GENESIS='0'*64).items():
            with self.subTest(key=key),self.assertRaises(ValueError):
                lease.scope('build-apk',{**env,key:value})
        with self.assertRaises(ValueError):
            lease.scope('build-apk',self.select(resume='{"origin_run":46480377137}'))

    def test_later_slot(self):
        env=self.select()
        env.update(R28_SLOT='6', R28_PARENT_MANIFEST='1234', R28_PARENT_MANIFEST_SHA='1'*64,
                   R28_PARENT_SHA='2'*64, R28_PARENT_IDENTITY='3'*64)
        self.assertEqual(lease.scope('build-apk',env)['parent_manifest'],1234)
        for key,value in dict(R28_SLOT='100',R28_PARENT_MANIFEST='0',R28_PARENT_MANIFEST_SHA='',
                              R28_PARENT_SHA=self.genesis,R28_PARENT_IDENTITY='',R28_PARENT_RUN='46480377137').items():
            with self.subTest(key=key),self.assertRaises(ValueError):
                lease.scope('build-apk',{**env,key:value})

    def test_scoped_reads_for_retained_s5_and_its_same_run_successor(self):
        import s5_recovery210 as pin
        self.head = '5'*40
        self.enterContext(patch.object(lease.subprocess, 'check_output', return_value=self.head+'\n'))
        env = self.select(resume=json.dumps(pin.SELECTOR))
        env.update(R28_SLOT='6', R28_PARENT_RUN=str(pin.RUN), R28_PARENT_SHA=pin.SHA,
                   R28_PARENT_IDENTITY=pin.IDENTITY, R28_PARENT_MANIFEST=str(pin.MANIFEST),
                   R28_PARENT_MANIFEST_SHA=pin.MANIFEST_SHA, R28_COLLECTION_CLAIM='555')
        self.assertEqual(lease.scope('build-apk', env)['parent_manifest'], pin.MANIFEST)
        for key, value in dict(R28_SLOT='1', R28_PARENT_RUN='', R28_PARENT_MANIFEST='123',
                               R28_PARENT_IDENTITY='1'*64, R28_PARENT_MANIFEST_SHA='2'*64,
                               R28_PARENT_SHA='3'*64, R28_COLLECTION_CLAIM=str(pin.CLAIM),
                               GITHUB_RUN_ID=str(pin.RUN)).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                lease.scope('build-apk', {**env, key:value})
        later = {**env, 'R28_SLOT':'7', 'R28_PARENT_RUN':'', 'R28_PARENT_MANIFEST':'789',
                 'R28_PARENT_MANIFEST_SHA':'1'*64, 'R28_PARENT_SHA':'2'*64, 'R28_PARENT_IDENTITY':'3'*64}
        self.assertEqual(lease.scope('build-apk', later)['parent_manifest'], 789)
        with self.assertRaises(ValueError):
            lease.scope('build-apk', {**later, 'R28_PARENT_RUN':str(pin.RUN)})

    def test_trial(self):
        env=self.select('verify-inputs')
        self.assertEqual(lease.scope('verify-inputs',env)['genesis'],self.genesis)
        with self.assertRaises(ValueError):
            lease.scope('verify-inputs',{**env,'GITHUB_REF':lease.REFS['build-apk']})
        for key in ('resume','ticket_id','ticket_sha','owner_alias_sha'):
            with self.subTest(key=key),self.assertRaises(ValueError):
                lease.scope('verify-inputs',self.select('verify-inputs',**{key:'obsolete'}))

    def test_two_runners_keep_the_decryption_key_with_the_reader(self):
        sys.path.insert(0,str(lease.HERE.parent/'preflight28/transport'))
        sys.path.insert(0,str(lease.HERE.parent/'preflight28/limits'))
        reader=self.root/'reader'
        writer=self.root/'writer'
        public='bare-ubuntu-lease-test'
        reader.mkdir()
        (writer/public).mkdir(parents=True)
        env=self.select('verify-inputs')
        rows=[{'fixture': 'finite URL'}]
        receive=Mock()
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(patch.object(lease.b,'ROOT',None))
            stack.enter_context(patch.dict(sys.modules,transfer=Mock()))
            stack.enter_context(patch('guard.active_job',return_value=(91,100)))
            stack.enter_context(patch('prepare.stage_tools'))
            stack.enter_context(patch.object(lease,'issue',return_value=rows))
            stack.enter_context(patch.object(lease,'receive',receive))
            with patch.dict(os.environ,{**env,'RUNNER_TEMP':str(reader),'GITHUB_JOB':'verify-inputs'}):
                lease.trial('trial-key')
            for name in ('public.pem','holder.json'):
                shutil.copyfile(reader/public/name,writer/public/name)
            with patch.dict(os.environ,{**env,'RUNNER_TEMP':str(writer),'GITHUB_JOB':'issue-inputs'}):
                with patch('guard.active_job',return_value=(999,100)),self.assertRaises(ValueError):
                    lease.trial('trial-issue')
                lease.trial('trial-issue')
            self.assertFalse((writer/public/'key.pem').exists())
            self.assertFalse((writer/public/'input.json').exists())
            shutil.copyfile(writer/public/'input.cms', reader/public/'input.cms')
            with patch.dict(os.environ,{**env,'RUNNER_TEMP':str(reader),'GITHUB_JOB':'verify-inputs','JOB_READ_TOKEN':''}):
                lease.trial('trial-receive')
            self.assertEqual(receive.call_args.args[:2], (rows,reader))
            self.assertFalse((reader/public/'input.json').exists())

    def test_expired_lease_or_mismatched_asset(self):
        import time
        now=int(time.time())
        rows=[dict(release=rid,asset=aid,size=spec.SIZE,sha256=spec.SHA,url='invalid')
              for spec,_,rid,aid,_,_ in lease.INPUTS]
        with patch.dict(os.environ, GH_TOKEN='',GITHUB_TOKEN=''):
            for expired in (now-1, now+1201):
                with self.assertRaisesRegex(ValueError, 'expired'):
                    lease.receive(rows,self.root,expired)
            rows[0]['asset']+=1
            with self.assertRaisesRegex(ValueError, 'Foreign'):
                lease.receive(rows,self.root,now+600)


if __name__ == '__main__':
    unittest.main()
