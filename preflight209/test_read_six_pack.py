import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import read_six_pack as pack


class SignedPackages(unittest.TestCase):
    def test_content_identity_control_and_link(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        source=root/'809'
        source.mkdir()
        control=root/'build/DEBIAN'
        control.mkdir(parents=True)
        (control/'control').write_text('Package: probe\nVersion: 1\nArchitecture: all\n'
                                      'Maintainer: Test <test@example.invalid>\nDescription: test\n')
        name='probe_1_all.deb'
        package=source/name
        subprocess.run(['dpkg-deb','-b',str(control.parent),str(package)],check=True,capture_output=True)
        record=dict(bytes=package.stat().st_size,sha256=hashlib.sha256(package.read_bytes()).hexdigest(),
                    package='probe',version='1',arch='all')
        for key,bad in [('bytes',0),('sha256','0'*64),('package','other'),('version','2'),('arch','i386')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                pack.stage_packages(source,root,{name:{**record,key:bad}})
            self.assertFalse((root/name).exists())
        pack.stage_packages(source,root,{name:record})
        self.assertTrue((root/name).samefile(package))
        alias='link.deb'
        (source/alias).symlink_to(package)
        with self.assertRaises(ValueError):
            pack.stage_packages(source,root,{alias:record})


if __name__ == '__main__':
    unittest.main()
