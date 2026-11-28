from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import receive_trial_terminal as trial

qc, draft, owner = trial.qc, trial.draft, trial.owner


def capture(d, ctx, seal, challenge):
    """Locally recorded structure; provider operations are not simulated as real service proof."""
    def write(name, obj):
        (d/name).write_bytes(qc.encode(obj))
    prefix = f"trial-r209-{ctx['run']}-a1-s02-"
    key = f"bare-personal-209-terminal-{ctx['run']}-1-s2-{seal['sha']}"
    write('42.bin',seal)
    def row(n,suffix):
        return dict(id=n,name=prefix+suffix,bytes=(d/f'{n}.bin').stat().st_size,sha256=qc.sha(d/f'{n}.bin'))
    cipher, sealref = row(41,'apk.age'), row(42,'apk-seal.json')
    cache = dict(id=60,key=key,ref='refs/heads/'+owner.BRANCH)
    write('43.bin',dict(schema=trial.TRANSPORT_RECEIPT,origin=ctx,repository_id=owner.REPO_ID,
          release_id=owner.RELEASE_ID,recipient=owner.RECIPIENT,destination_commitment=owner.DESTINATION_HASH,
          source_cache=cache,cipher=cipher,seal=sealref))
    receipt = row(43,'apk-owner-receipt.json')
    entries = [dict(id=r['id'],name=r['name'],size=r['bytes'],digest='sha256:'+r['sha256'],state='uploaded')
               for r in (cipher,sealref,receipt)]
    write('assets.json',entries)
    write('release.json',dict(id=owner.RELEASE_ID,draft=True,assets=entries,
          url=f'https://api.github.com/repos/{owner.REPO}/releases/{owner.RELEASE_ID}'))
    run = dict(id=ctx['run'],run_attempt=1,head_sha=ctx['producer_sha'],head_branch=owner.BRANCH,
               event='workflow_dispatch',path=trial.WORKFLOW,actor=owner.OWNER,repository=dict(id=owner.REPO_ID),
               head_repository=dict(id=owner.REPO_ID),status='completed',conclusion='success')
    write('run.json',run)
    stamp = '2026-11-29T00:00:00Z'
    def step(name, status):
        return dict(name=name,conclusion=status,started_at=stamp,completed_at='2026-11-29T00:00:05Z')
    shared=dict(run_id=ctx['run'],run_attempt=1,head_sha=ctx['producer_sha'],head_branch=owner.BRANCH,
                status='completed',conclusion='success')
    write('worker.json',dict(shared,id=50,name='restore-trial / Compile APK slot 2',steps=[
          step(trial.BUILD,'success'),step(trial.GATE,'failure'),step(trial.STEP,'skipped'),step(trial.RETRY,'skipped'),
          step(draft.WORKER_STEP,'success')]))
    write('recovery.json',dict(shared,id=51,name='restore-trial / Recover original encrypted cache slot 2',
                                steps=[step(draft.RECOVERY_STEP,'success')]))
    (d/'worker.log').write_text(f'{stamp} R209_TRIAL_TERMINAL {json.dumps(challenge)}\n'
        f'{stamp} R209_TRIAL_TERMINAL_GATE_DENIED total=21 visible=20\n'
        f"{stamp} R209_ENCRYPTED_CACHE 60 {key} {sealref['sha256']}\n")
    note = dict(run=ctx['run'],ordinal=2,claim=ctx['claim'],receipt_id=43,receipt_sha=receipt['sha256'],
                cipher_id=41,seal_id=42)
    (d/'recovery.log').write_text(f'{stamp} R209_PRIVATE_TERMINAL {json.dumps(note)}\n')
    source = dict(id=ctx['run'],head_sha=ctx['producer_sha'],repository_id=owner.REPO_ID,head_repository_id=owner.REPO_ID)
    write('inventory.json',dict(total_count=2,artifacts=[dict(id=i,name=f"r209-{ctx['run']}-a1-s02-{name}",
          workflow_run=source) for i,name in enumerate(('key','descriptor'),80)]))


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'),'requires real age disposable identities')
class TrialOwnerRead(unittest.TestCase):
    def test_complete_source_decrypts_with_the_originating_key_only(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)
            identity=d/'disposable'
            subprocess.run(['age-keygen','-o',identity],capture_output=True,check=True)
            recipient=subprocess.check_output(['age-keygen','-y',identity],text=True).strip()
            args=SimpleNamespace(inputs=d,identity=identity,run=998,head='a'*40,parent='b'*64,slot=2,claim=803)
            ctx=qc.origin(args)
            from relay_trial import seal_trial
            ctx_env=dict(GITHUB_RUN_ID=str(args.run),R28_SLOT=str(args.slot),R28_COLLECTION_CLAIM=str(args.claim),
                         GITHUB_SHA=args.head,R28_PARENT_SHA=args.parent)
            with patch.object(qc,'RECIPIENT',recipient), patch.object(owner,'RECIPIENT',recipient):
                logged=io.StringIO()
                with patch.dict(os.environ,ctx_env), redirect_stdout(logged):
                    seal_trial(d/'sealed')
                note=logged.getvalue().splitlines()
                self.assertEqual(len(note),1)
                self.assertTrue(note[0].startswith('R209_TRIAL_TERMINAL '))
                challenge=json.loads(note[0].split(' ',1)[1])
                seal=qc.document(d/'sealed/seal.json')
                shutil.copyfile(d/'sealed'/qc.CIPHER,d/'41.bin')
                capture(d,ctx,seal,challenge)
                result=trial.take(args)
                self.assertEqual((result['ciphertext_sha256'],result['apk_sha256'],result['apk_bytes']),
                                 (seal['sha'],trial.APK_SHA256,trial.APK_BYTES))
                for file,modify in [
                        ('run.json',lambda j: j.update(path=owner.WORKFLOW)),
                        ('worker.json',lambda j: j['steps'][2].update(conclusion='success')),
                        ('inventory.json',lambda j: j.update(total_count=3)),
                        ('assets.json',lambda j: j[0].update(name=j[0]['name'][6:])),
                        ('43.bin',lambda j: j.update(schema=draft.SCHEMA))]:
                    path=d/file
                    original=path.read_bytes()
                    data=json.loads(original);modify(data);path.write_bytes(qc.encode(data))
                    with self.subTest(file=file),self.assertRaises(ValueError):
                        trial.take(args)
                    path.write_bytes(original)
                log=d/'worker.log'
                original=log.read_text()
                log.write_text(original.replace(trial.APK_SHA256,'0'*64))
                with self.assertRaisesRegex(ValueError,'captured physical producer'):
                    trial.take(args)
                log.write_text(original)
                cipher_path=d/'41.bin'
                body=cipher_path.read_bytes()
                cipher_path.write_bytes(body[:-1])
                with self.assertRaisesRegex(ValueError,'physical service digest'):
                    trial.take(args)
                cipher_path.write_bytes(body)
                other=d/'other'
                subprocess.run(['age-keygen','-o',other],capture_output=True,check=True)
                args.identity=other
                with self.assertRaises(subprocess.CalledProcessError):
                    trial.take(args)
