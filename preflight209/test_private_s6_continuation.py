"""Two-part S6 contract and independent receipt-to-admission provenance."""
import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import test_private_s2_continuation as base
import s6_209_parent as parent
import private_receipt as receipt


class TestS6Receipt(base.TestS2Receipt):
    def setUp(self):
        self.enterContext(patch.object(base,'parent',parent))
        raw=Path(__file__).with_name('retained-s6-816113320.json').read_bytes()
        self.enterContext(patch.object(base,'manifest_bytes',return_value=raw))
        super().setUp()
        # Exercise physical-job/manifest/privacy/admit with immutable S6 metadata.
        # The full 2.48 GB authenticated transfer is separately exercised by Actions.
        self.archive=self.enterContext(patch.object(receipt,'download_archive'))

    def issue(self):
        self.env['GITHUB_JOB']='checkpoint-privacy'
        doc=receipt.produce(self.api)
        self.archive.assert_called_with(self.api)
        self.producer.update(status='completed',conclusion='success',completed_at=base.stamp(base.NOW))
        self.assertEqual(len(doc['authenticated']),3)
        self.assertEqual(len(doc['nonredirecting_404']),6)
        self.assertEqual(self.api.anonymous_status.call_count,6)
        self.env['GITHUB_JOB']='admit'
        return doc

    def test_two_job_production_route(self):
        self.consume(self.issue())
        self.assertIn('ordinal=7\n',self.outputs.read_text())
        self.assertIn('manifest=816113320',self.outputs.read_text())

    def test_no_certificate_for_byte_mismatch_public_or_rate_limited(self):
        self.env['GITHUB_JOB']='checkpoint-privacy'
        with patch.object(self.api,'download',side_effect=ValueError('bad manifest hash')),self.assertRaises(ValueError):
            receipt.produce(self.api)
        with patch.object(receipt,'download_archive',side_effect=ValueError('bad full archive hash')),self.assertRaises(ValueError):
            receipt.produce(self.api)
        for index in range(6):
            self.api.anonymous_status.side_effect=[None]*index+[ValueError('public or redirected')]
            with self.subTest(index=index),self.assertRaises(ValueError): receipt.produce(self.api)
        self.api.anonymous_status.side_effect=[None]*5+[base.NOW+receipt.MAX_WAIT+1]
        with self.assertRaises(ValueError): receipt.produce(self.api)

    def test_exact_manifest_and_order(self):
        doc=json.loads(self.raw_manifest)
        parent.verify_manifest(doc)
        for mutate in ('reverse','duplicate','size','sha','producer'):
            bad=copy.deepcopy(doc)
            if mutate=='reverse': bad['parts'].reverse()
            elif mutate=='duplicate': bad['parts'][1]=bad['parts'][0]
            elif mutate=='size': bad['parts'][1]['bytes']+=1
            elif mutate=='sha': bad['parts'][1]['sha256']='0'*64
            else: bad['producer_sha']='0'*40
            with self.subTest(mutate=mutate),self.assertRaises(ValueError): parent.verify_manifest(bad)


class CombinedArchive(unittest.TestCase):
    def test_actual_concatenation_and_reject_swapped_or_short_bytes(self):
        chunks=[b'first-part',b'second-part']
        parts=tuple(dict(id=i+1,bytes=len(b),sha256=hashlib.sha256(b).hexdigest()) for i,b in enumerate(chunks))
        all_bytes=b''.join(chunks)
        with patch.multiple(receipt,PARTS=parts,PART_BYTES=len(all_bytes),PART_SHA=hashlib.sha256(all_bytes).hexdigest()):
            api=Mock()
            def send(aid,size,digest,destination):
                data=chunks[aid-1]
                self.assertEqual((len(data),hashlib.sha256(data).hexdigest()),(size,digest))
                destination.write(data[:2]);destination.write(data[2:])
            api.download.side_effect=send
            receipt.download_archive(api)
            self.assertEqual([c.args[0] for c in api.download.call_args_list],[1,2])
            with patch.object(receipt,'PARTS',parts[::-1]),self.assertRaises(ValueError):receipt.download_archive(api)
            api.download.side_effect=lambda aid,size,digest,dst:dst.write(chunks[aid-1][:-1])
            with self.assertRaises(ValueError):receipt.download_archive(api)


if __name__=='__main__':unittest.main()
