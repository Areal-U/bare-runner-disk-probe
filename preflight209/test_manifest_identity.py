"""Reject real coexistence collisions without rejecting the fixed push protocol."""
import copy
import unittest
import xml.etree.ElementTree as ET
import owner_apk as qc


def manifest():
    root = ET.Element('manifest', package=qc.PACKAGE)
    for suffix in qc.PERMISSION_SUFFIXES:
        ET.SubElement(root, 'permission', name=qc.PACKAGE+suffix)
    queries = ET.SubElement(root, 'queries')
    ET.SubElement(ET.SubElement(queries, 'intent'), 'action', name='org.barebrowser.push.REGISTER')
    app = ET.SubElement(root, 'application', taskAffinity=qc.PACKAGE)
    for name, suffixes in qc.PROVIDERS.items():
        ET.SubElement(app, 'provider', name=name, authorities=';'.join(qc.PACKAGE+s for s in suffixes))
    receiver = ET.SubElement(app, 'receiver', name=qc.PUSH_RECEIVER, exported='true')
    intent = ET.SubElement(receiver, 'intent-filter')
    for suffix in ('NEW_ENDPOINT', 'MESSAGE', 'REGISTRATION_FAILED'):
        ET.SubElement(intent, 'action', name='org.barebrowser.push.'+suffix)
    return root


class Identity(unittest.TestCase):
    def test_protocol_and_exact_personal_task(self):
        qc.check_manifest(manifest(), qc.PACKAGE)

    def test_actual_identity_collisions_still_fail(self):
        for value in ('org.barebrowser', 'org.barebrowser.personalized', 'org.barebrowser.push.MESSAGE'):
            for attribute in ('name', 'permission', 'readPermission', 'writePermission', 'taskAffinity'):
                root = manifest()
                ET.SubElement(root.find('application'), 'service', {attribute:value})
                with self.subTest(value=value, attribute=attribute), self.assertRaises(ValueError):
                    qc.check_manifest(root, qc.PACKAGE)
        for path,attribute,value in (
                ('.','package','org.barebrowser'),
                ('application/provider','authorities','org.barebrowser.FileProvider'),
                ('permission','name','org.barebrowser.permission.DEBUG')):
            root = manifest()
            root.find(path).set(attribute,value)
            with self.subTest(path=path), self.assertRaises(ValueError): qc.check_manifest(root,qc.PACKAGE)

    def test_exception_is_bound_to_path_attribute_component_and_count(self):
        for mutation in ('wrong-path','wrong-component','duplicate-register','duplicate-reply',
                         'extra-reply','missing-reply','disabled-export','permission-on-action'):
            root=manifest()
            app=root.find('application')
            receiver=app.find('receiver')
            intent=receiver.find('intent-filter')
            if mutation=='wrong-path':
                ET.SubElement(ET.SubElement(app,'intent-filter'),'action',name='org.barebrowser.push.REGISTER')
            elif mutation=='wrong-component': receiver.set('name','another.Receiver')
            elif mutation=='duplicate-register':
                root.find('queries/intent').append(copy.deepcopy(root.find('queries/intent/action')))
            elif mutation=='duplicate-reply': intent.append(copy.deepcopy(intent.find('action')))
            elif mutation=='extra-reply': ET.SubElement(intent,'action',name='org.barebrowser.push.OTHER')
            elif mutation=='missing-reply': intent.remove(intent.find('action'))
            elif mutation=='disabled-export': receiver.set('exported','false')
            elif mutation=='permission-on-action': intent.find('action').set('permission','org.barebrowser.push.MESSAGE')
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): qc.check_manifest(root,qc.PACKAGE)


if __name__=='__main__': unittest.main()
