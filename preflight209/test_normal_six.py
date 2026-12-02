import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

with patch.dict(os.environ, RUNNER_TEMP=tempfile.gettempdir()):
    import normal_six as six


class PackagePreparation(unittest.TestCase):
    def test_signed_recipe_uses_local_debs_and_install_recipe(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        got=[]
        def observe(source,target,receipts):
            self.assertEqual(source,root/'bare-apt-packages/809')
            self.assertEqual(target,root/'verified-six')
            self.assertEqual(len(receipts),6)
            got.extend(receipts)
        with patch.dict(os.environ,RUNNER_TEMP=str(root)),patch.object(six,'stage_packages',observe):
            six.stage()
        self.assertEqual(len(got),6)
        self.assertTrue((root/'round26-pool-install.py').is_file())
        path=root/'verified-six/receipts.json'
        path.write_text(json.dumps({}))
        with self.assertRaises(ValueError):
            six.read_receipts(path)


if __name__ == '__main__':
    unittest.main()
