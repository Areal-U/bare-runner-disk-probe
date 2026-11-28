"""Diagnostic transport can only accept a restored graph plus an exact private cache receipt."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault('RUNNER_TEMP', tempfile.gettempdir())
import relay_trial as trial
import test_storage_admission as storage_inputs


class TerminalTrial(unittest.TestCase):
    def test_both_independent_results_and_skipped_primary_are_required(self):
        env=dict(R28_SLOT='2',GITHUB_JOB='certify',WORKER='apk',PEER='apk',READBACK='false',ADVANCED='false',
                 TRIAL_APK_GATE='true',TRIAL_FIRST_PUT='skipped',TRIAL_RETRY_PUT='skipped',TRIAL_CACHE_STATUS='cache',
                 TERMINAL='',PRIVATE_RECEIPT='730',CIPHER_ID='731',RECEIPT_SHA='f'*64,
                 TRIAL_MANIFEST='531',R28_PARENT_MANIFEST='531',TRIAL_MANIFEST_SHA='c'*64,
                 R28_PARENT_MANIFEST_SHA='c'*64,TRIAL_SHA='d'*64,R28_PARENT_SHA='d'*64,
                 TRIAL_IDENTITY='e'*64,R28_PARENT_IDENTITY='e'*64)
        with patch.dict(os.environ,env), patch.object(trial.bridge,'output') as output:
            trial.certify()
            self.assertEqual(output.call_args.kwargs['kind'],'trial-restored')
            self.assertEqual(output.call_args.kwargs['artifact'],'730')
            for key,value in [('TRIAL_APK_GATE',''),('TRIAL_FIRST_PUT','success'),('TRIAL_RETRY_PUT','failure'),
                              ('TRIAL_CACHE_STATUS','cache-preserved-unconfirmed'),('TERMINAL','731'),
                              ('CIPHER_ID','730'),('PRIVATE_RECEIPT',''),('TRIAL_MANIFEST','123'),
                              ('TRIAL_IDENTITY','0'*64),('PEER','verify-only'),('WORKER','checkpoint')]:
                with self.subTest(key=key), patch.dict(os.environ,{key:value}), self.assertRaises(ValueError):
                    trial.certify()

    def test_gate_records_only_the_observed_incomplete_inventory(self):
        with tempfile.TemporaryDirectory() as t, patch.dict(os.environ,storage_inputs.ENV | dict(
            RUNNER_TEMP=t,R28_SLOT='2',GITHUB_JOB='compile-probe',GITHUB_RUN_ID='17')), \
             patch.object(trial.bridge,'output') as output:
            directory=Path(t)/'bare-official/exchange/slot209/owner'
            directory.mkdir(parents=True)
            for name in ('Bare-Personal-2.0.9-arm64-v8a.tar.age','seal.json'):
                (directory/name).write_bytes(b'sample')
            provider=storage_inputs.Provider()
            # Use one complete pass through storage.admit's six real list layouts.
            # The same provider+event+clock shape is shared with the original 21/20 replay.
            with patch.object(trial.bridge,'api_json',side_effect=provider.get), \
                 patch.object(trial.storage,'INVENTORY_SECONDS',200), \
                 patch.dict(os.environ,R28_STORAGE_UNTIL=str(int(time.time())+60*86400)), \
                 self.assertRaisesRegex(trial.storage.IncompleteArtifactInventory,'20 distinct observed IDs'):
                trial.terminal_gate()
            output.assert_called_once_with(recorded_apk_denial='true')
            output.reset_mock()
            with patch.object(trial.bridge,'api_json',side_effect=OSError('service unavailable')), \
                 self.assertRaises(OSError):
                trial.terminal_gate()
            output.assert_not_called()


if __name__=='__main__':
    unittest.main()
