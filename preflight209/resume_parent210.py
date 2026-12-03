"""Bind the one retained S5 read to slot 6 of its admitted successor."""
import hashlib
import re

import s5_recovery210 as original
from checkpoint209 import encode, require


def original_parent(env):
    replacement_context(env)
    require(env.get('R28_PARENT_RUN') == str(original.RUN) and env.get('R28_SLOT') == str(original.ORDINAL+1) and
            env.get('GITHUB_RUN_ATTEMPT') == '1' and env['GITHUB_RUN_ID'] != str(original.RUN) and
            env['GITHUB_SHA'] == env['R28_HEAD_SHA'] and env['GITHUB_SHA'] != original.HEAD and
            env.get('R209_GENESIS') == original.GENESIS and
            env.get('R28_PARENT_MANIFEST') == str(original.MANIFEST) and
            env.get('R28_PARENT_MANIFEST_SHA') == original.MANIFEST_SHA and
            env.get('R28_PARENT_SHA') == original.SHA and env.get('R28_PARENT_IDENTITY') == original.IDENTITY,
            'Wrong S5 predecessor, receiving slot or successor claim')
    return original.RUN


def replacement_context(env):
    claim = env.get('R28_COLLECTION_CLAIM', '')
    require(env['GITHUB_RUN_ID'] not in tuple(map(str, original.ORIGINS)) and
            env['GITHUB_SHA'] not in original.HEADS and
            re.fullmatch('[1-9][0-9]{0,18}', claim) and int(claim) not in original.CLAIMS,
            'Historical producer, consumer or claim cannot own a replacement slot')


def parent_run(env, inputs):
    current = int(env['GITHUB_RUN_ID'])
    if original.selector(inputs.get('resume')):
        require(int(env['R28_SLOT']) > original.ORDINAL, 'The S5 continuation starts at slot 6')
        if env['R28_SLOT'] == str(original.ORDINAL+1):
            return original_parent(env)
        replacement_context(env)
    require(not env.get('R28_PARENT_RUN'), 'Foreign predecessor for the current slot')
    return current


def check_manifest(record):
    raw = encode(record)
    require(len(raw) == original.MANIFEST_BYTES and hashlib.sha256(raw).hexdigest() == original.MANIFEST_SHA,
            'Descriptor differs from the immutable S5 manifest')


def check_restore(env, record):
    if env.get('R28_PARENT_RUN'):
        original_parent(env)
        check_manifest(record)
        return True
    require(record['run'] == int(env['GITHUB_RUN_ID']) and record['attempt'] == 1 and
            record['ordinal'] == int(env['R28_SLOT']) - 1 and record['producer_sha'] == env['R28_HEAD_SHA'] and
            record['sha256'] == env['R28_PARENT_SHA'] and record['identity'] == env['R28_PARENT_IDENTITY'],
            'Restored predecessor differs from this run and slot')
    return False
