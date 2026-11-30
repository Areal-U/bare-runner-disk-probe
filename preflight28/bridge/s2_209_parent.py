"""The retained S2, not an arbitrary older revision, accepted by this reviewed consumer."""
import hashlib
import json
import s1_209_parent as common

RUN = 46391299493
HEAD = '888760c941e32de210217a6cf5efba6e61f12f61'
TREE = 'f5157808538ff466ffde648f1714d7f03c335db8'
ORDINAL = 2
REMAINING = 38052
MANIFEST = 812623332
MANIFEST_SHA = 'a3c650424b27d56ed13733d33d271a76e5001b029ddebea15b53f598adc811c3'
PART = 812621191
SHA = '67ab08ee09f9afc0ebcde506f126ffce50cedd370388a7c3560a8872b94fc743'
IDENTITY = 'c74e5c7b45a06a845e073e892b9779bc380b5633a311ee9d4715573bb416a7b0'
SIZE = 1585960220
GENESIS = common.GENESIS
CLAIM = 812031974
CLAIM_SHA = '8d0693404cd705c4925252bfc50d46084cbee52d57dff3856cfb53bc14eb4918'
CLAIM_NAME = 'bare-personal-209-after-46349244533-claim.json'
SELECTOR = dict(origin_run=RUN, ordinal=ORDINAL, manifest_id=MANIFEST, manifest_sha=MANIFEST_SHA)
verify_checkout = common.verify_checkout


def expected_head(origin, ordinal, head, manifest_id, manifest_sha):
    common.require(origin == RUN and (ordinal, manifest_id, manifest_sha) == (ORDINAL, MANIFEST, MANIFEST_SHA),
                   'Only the retained S2 manifest may cross this producer revision')
    verify_checkout(head)
    return HEAD


def verify_manifest(record):
    canonical = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')
    common.require(hashlib.sha256(canonical).hexdigest() == MANIFEST_SHA and
                   record['parts'] == [dict(id=PART, name=f'r209-{RUN}-a1-s02-p00', bytes=SIZE, sha256=SHA)] and
                   record['sha256'] == SHA and record['identity'] == IDENTITY and record['producer_sha'] == HEAD and
                   record['run'] == RUN and record['ordinal'] == ORDINAL and record['attempt'] == 1,
                   'Retained S2 descriptor or archive identity differs from the original manifest')
