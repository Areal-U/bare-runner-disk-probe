"""Exercise the real production seal CLI and the isolated owner handoff on the builder's Python."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import owner_apk as qc
import test_owner_apk as replay
from receipt_journal import timestamp


class BuilderChecks(unittest.TestCase):
    def test_seal_cli_and_rejected_ubo(self):
        sdk, official, android_jar, key = (Path(os.environ['R209_' + name]) for name in
                                          ('TEST_SDK', 'OFFICIAL_APK', 'ANDROID_JAR', 'PUBLIC_TEST_KEY'))
        self.assertEqual(qc.sha(official), qc.OFFICIAL_APK)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = replay.fixture(root, sdk, android_jar, key, official)
            origin = replay.context()
            report = root / 'trial.json'
            report.write_bytes(qc.encode(replay.report(apk, slot=origin.slot)))
            destination = root / 'sealed'
            command = [sys.executable, qc.__file__, 'seal', '--apk', apk, '--report', report,
                       '--sdk', sdk, '--run', str(origin.run), '--head', origin.head, '--slot', str(origin.slot),
                       '--parent', origin.parent, '--claim', str(origin.claim), '--out', destination]
            run = subprocess.run(command, capture_output=True, text=True, timeout=240)
            self.assertEqual(run.returncode, 0, run.stderr[-3200:])
            observation, = [json.loads(row.removeprefix('R209_APK_QC ')) for row in run.stderr.splitlines()
                            if row.startswith('R209_APK_QC ')]
            self.assertEqual(observation['result'], 'accepted')
            self.assertEqual(observation['stages'], dict.fromkeys(qc.STAGES, 'passed'))
            seal = qc.document(destination / 'seal.json')
            self.assertEqual(json.loads(run.stdout), seal)
            qc.check_seal(seal, qc.origin(origin))
            qc.check_cipher(destination / qc.CIPHER, seal)
            stages = []
            with patch.object(qc.collector, 'UBO_SHA', '0' * 64), self.assertRaisesRegex(ValueError, 'Wrong bundled uBO'):
                qc.check_apk(apk, sdk, qc.collector.CI_CERT, stage=stages.append)
            self.assertEqual(stages[-1], 'bundled_ubo')

    def test_github_fractional_utc(self):
        whole = '2026-12-03T08:28:25'
        self.assertEqual(timestamp(whole + '.1234567Z'), timestamp(whole + '.123456+00:00'))
        self.assertEqual(timestamp(whole + '.1Z'), timestamp(whole + '.100000Z'))
        for suffix in ('.123xZ', '.1234567', '.1234567Zgarbage', '.1234567+29:00'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                timestamp(whole + suffix)


if __name__ == '__main__':
    print(f"QC interpreter={sys.executable} resolved={Path(sys.executable).resolve()} version={sys.version}", flush=True)
    if sys.version_info[:3] != (3, 10, 12):
        raise SystemExit('Run using the Ubuntu 22.04 builder system Python')
    for name in ('R209_TEST_SDK', 'R209_OFFICIAL_APK', 'R209_ANDROID_JAR', 'R209_PUBLIC_TEST_KEY'):
        if not os.environ.get(name):
            raise SystemExit('Missing required real fixture: ' + name)
    suite = unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(BuilderChecks),
                                replay.AndroidReplay('test_real_official_and_private_flow')])
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() and not outcome.skipped else 1)
