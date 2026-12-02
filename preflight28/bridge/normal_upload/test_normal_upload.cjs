'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {invoke, validateScope, validateWorker, checkedBundle} = require('./index.cjs');

const ORIGINAL = {origin_run:46833579483, ordinal:1, manifest_id:821838671,
  manifest_sha:'d57d80175405c46756d344ef2f8390bf5c7d14650bee26c723249a75e1fa6ed6'};
const genesis = 'b007c26dcb1347e713f1649e54e68b5c1a71b583a8e52a706e048f8f493513f6';

function writeEvent(env, resume) {
  const event = {repository:{id:1450926240, full_name:env.GITHUB_REPOSITORY}, sender:{id:292261483, login:'Areal-U'},
    inputs:{mode:'build-apk', resume:resume ? JSON.stringify(resume) : ''}};
  fs.writeFileSync(env.GITHUB_EVENT_PATH, JSON.stringify(event));
}

function personal(f) {
  const ref = 'refs/heads/bare-coexist-v2.0.10';
  const env = {...f.env, GITHUB_REF:ref, BARE_GENERATION:'2.0.10', GITHUB_SHA:f.env.R28_HEAD_SHA,
    GITHUB_EVENT_NAME:'workflow_dispatch', GITHUB_ACTOR:'Areal-U', R209_GENESIS:genesis,
    GITHUB_EVENT_PATH:path.join(f.temp, 'event.json'), R28_COLLECTION_CLAIM:'888019997',
    GITHUB_WORKFLOW_REF:`${f.env.GITHUB_REPOSITORY}/.github/workflows/bare-checkpoint-transfer.yml@${ref}`};
  writeEvent(env, null);
  return env;
}

function fixture() {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'normal-upload-test-'));
  const normal = path.join(temp, 'r28-normal');
  fs.mkdirSync(normal);
  const outcome = path.join(normal, 'outcome.json');
  const cipher = path.join(normal, 'checkpoint.cms');
  const env = {
    ...process.env,
    GITHUB_REF: 'refs/heads/bare-coexist-v2.0.4', BARE_GENERATION: '',
    GITHUB_REPOSITORY: 'Areal-U/bare-runner-disk-probe', GITHUB_RUN_ID: '45508307820', GITHUB_RUN_ATTEMPT: '1',
    GITHUB_JOB: 'compile-probe', R28_SLOT: '2', R28_HEAD_SHA: '3'.repeat(40),
    RUNNER_TEMP: temp, GITHUB_OUTPUT: path.join(temp, 'real-output'),
    INPUT_NAME: 'r28-45508307820-a1-s02-outcome', INPUT_PATH: outcome + '\n' + cipher, INPUT_OVERWRITE: 'false',
    'INPUT_RETENTION-DAYS': '1', 'INPUT_COMPRESSION-LEVEL': '0', 'INPUT_IF-NO-FILES-FOUND': 'error',
  };
  const record = {schema: 'bare-r28-checkpoint-private-v1', run: Number(env.GITHUB_RUN_ID), attempt: 1, ordinal: 2, producer_sha: env.R28_HEAD_SHA,
    key: 'bare-coexist-204-45508307820-1-checkpoint-production-s2', status: 'candidate',
    bytes: 12, sealed_bytes: 24, sealed_sha: '8'.repeat(64)};
  fs.writeFileSync(outcome, JSON.stringify(record));
  fs.writeFileSync(cipher, Buffer.alloc(24));
  fs.writeFileSync(env.GITHUB_OUTPUT, '');
  return {temp, outcome, cipher, env, record, close: () => fs.rmSync(temp, {recursive: true, force: true})};
}

test('only fixed attempt, ordinal, name, canonical paths, retention and unchanged encrypted extent', () => {
  const f = fixture();
  try {
    assert.doesNotThrow(() => validateScope(f.env));
    for (const change of [
      {GITHUB_RUN_ATTEMPT: '2'}, {GITHUB_JOB: 'send'}, {INPUT_NAME: f.env.INPUT_NAME + '-retry'},
      {'INPUT_COMPRESSION-LEVEL': '9'}, {INPUT_OVERWRITE: 'true'}, {'INPUT_RETENTION-DAYS': '2'},
      {'INPUT_IF-NO-FILES-FOUND': 'ignore'}, {INPUT_PATH: f.env.INPUT_PATH + '\n*'},
    ]) assert.throws(() => validateScope({...f.env, ...change}));
    fs.appendFileSync(f.cipher, 'wrong size');
    assert.throws(() => validateScope(f.env));
    fs.unlinkSync(f.cipher);
    fs.symlinkSync(f.outcome, f.cipher);
    assert.throws(() => validateScope(f.env));
    fs.writeFileSync(f.outcome, JSON.stringify({...f.record, status: 'verify-only'}));
    assert.doesNotThrow(() => validateScope({...f.env, INPUT_PATH: f.outcome}));
    assert.throws(() => validateScope(f.env));
  } finally { f.close(); }
});

test('the generation selects the artifact name, key, schema and allowed checkpoint slot together', () => {
  const f = fixture();
  try {
    const parent = '5'.repeat(64);
    const env = personal(f);
    for (const slot of [1, 12, 13, 99, 100]) {
      env.R28_SLOT = String(slot);
      env.R28_PARENT_SHA = env.R28_PARENT_IDENTITY = slot === 1 ? genesis : parent;
      env.R28_PARENT_MANIFEST = slot === 1 ? '' : '718274';
      env.R28_PARENT_MANIFEST_SHA = slot === 1 ? '' : 'a'.repeat(64);
      env.INPUT_NAME = `r210-${env.GITHUB_RUN_ID}-a1-s${String(slot).padStart(2,'0')}-outcome`;
      const record = {...f.record, schema:'bare-personal-210-checkpoint-v1', ordinal:slot,
        key:`bare-personal-210-${env.GITHUB_RUN_ID}-1-checkpoint-s${slot}`,
        parent_sha:env.R28_PARENT_SHA, parent_identity:env.R28_PARENT_IDENTITY};
      fs.writeFileSync(f.outcome, JSON.stringify(record));
      if (slot < 100) {
        assert.doesNotThrow(() => validateScope(env));
        for (const change of [{BARE_GENERATION: '2.0.9'}, {R28_PARENT_RUN: '46480377137'},
          {GITHUB_REF: 'refs/heads/bare-personal-2.0.10-preflight.1'}, {R209_RELAY_TRIAL: 'true'},
          {GITHUB_WORKFLOW_REF: 'unrelated'}]) {
          assert.throws(() => validateScope({...env, ...change}));
        }
      }
      else assert.throws(() => validateScope(env));
      assert.throws(() => validateScope({...env, INPUT_NAME:env.INPUT_NAME.replace('r210-','r28-')}));
      fs.writeFileSync(f.outcome, JSON.stringify({...record, key:f.record.key}));
      assert.throws(() => validateScope(env));
    }
  } finally { f.close(); }
});

test('validate the admitted S1 replacement before build and on sealed and terminal relay attempts', () => {
  const f = fixture();
  try {
    const env = {...personal(f), R28_PARENT_RUN:String(ORIGINAL.origin_run), R28_PARENT_MANIFEST:String(ORIGINAL.manifest_id),
      R28_PARENT_MANIFEST_SHA:ORIGINAL.manifest_sha, R28_PARENT_SHA:'4e36b91f2013cc7b5b4462d50a8803c47fd584b2c1bc0a5b38d884500a3d44be',
      R28_PARENT_IDENTITY:'37b1b6891434980de696de7bdc6f3df1e9f51897699c5c0fee6ac135de775889',
      INPUT_NAME:`r210-${f.env.GITHUB_RUN_ID}-a1-s02-outcome`};
    writeEvent(env, ORIGINAL);
    fs.unlinkSync(f.outcome);
    const ctx = validateWorker(env);
    assert.equal(ctx.run, Number(env.GITHUB_RUN_ID));
    assert.equal(ctx.ordinal, 2);
    fs.writeFileSync(f.outcome, JSON.stringify({...f.record, ...ctx}));
    assert.doesNotThrow(() => validateScope(env));
    for (const change of [{R28_PARENT_RUN:''}, {R28_PARENT_RUN:'46833579484'}, {R28_PARENT_SHA:'0'.repeat(64)},
      {R28_PARENT_IDENTITY:'0'.repeat(64)}, {R28_PARENT_MANIFEST:'821838672'}, {R28_PARENT_MANIFEST_SHA:'0'.repeat(64)},
      {R28_COLLECTION_CLAIM:'821143151'}, {R28_COLLECTION_CLAIM:''}, {R28_SLOT:'3'}, {GITHUB_RUN_ATTEMPT:'2'}]) {
      assert.throws(() => validateWorker({...env, ...change}));
      assert.throws(() => validateScope({...env, ...change}));
    }
    for (const invalid of [null, {...ORIGINAL, manifest_id:ORIGINAL.manifest_id+1}]) {
      writeEvent(env, invalid);
      assert.throws(() => validateWorker(env));
    }
    writeEvent(env, ORIGINAL);
    for (const reason of ['apk','failed']) {
      fs.writeFileSync(f.outcome, JSON.stringify({...ctx,status:reason}));
      assert.doesNotThrow(() => validateScope({...env, INPUT_PATH:f.outcome}));
    }
    const next = {...env, R28_SLOT:'3', R28_PARENT_RUN:'', R28_PARENT_MANIFEST:'7788',
      R28_PARENT_MANIFEST_SHA:'4'.repeat(64), R28_PARENT_SHA:'5'.repeat(64), R28_PARENT_IDENTITY:'6'.repeat(64)};
    assert.equal(validateWorker(next).ordinal, 3);
    assert.throws(() => validateWorker({...next,R28_PARENT_RUN:env.R28_PARENT_RUN}));
  } finally { f.close(); }
});

test('storage quota annotations are distinct from generic errors, forged log commands, and incomplete summaries', async () => {
  const f = fixture();
  try {
    const bundle = path.join(f.temp, 'test-sdk.cjs');
    const quota = '::error::Failed to CreateArtifact: Artifact storage quota has been hit. Unable to upload any new artifacts.';
    for (const [log, status] of [
      [quota + ' Usage is recalculated every 6-12 hours.', 'quota-denied'],
      ['Upload failed because of a quota on the local volume', 'transfer-unknown'],
      ['source file: ' + quota, 'transfer-unknown'],
      ['::error::Failed to CreateArtifact: Artifact storage quota', 'transfer-unknown'],
      ['::set-output name=artifact-id::12345', 'transfer-unknown'],
      ['::error::InternalServerError', 'transfer-unknown'],
    ]) {
      fs.writeFileSync(bundle, `console.error(${JSON.stringify(log)}); process.exitCode = 1\n`);
      assert.deepEqual(await invoke(bundle, f.env), {status});
    }
    assert.equal(fs.readFileSync(f.env.GITHUB_OUTPUT, 'utf8'), '');
  } finally { f.close(); }
});

test('passes official multiline output format while isolating SDK output from the real step', async () => {
  const f = fixture();
  try {
    const bundle = path.join(f.temp, 'test-sdk.cjs');
    const delimiter = 'ghadelimiter_2772ae1b-9004-4ee8-8e67-4c6d60826580';
    const digest = 'a'.repeat(64);
    const out = (key, value) => `${key}<<${delimiter}\n${value}\n${delimiter}\n`;
    const good = out('artifact-id', '2345') + out('artifact-url', 'https://github.com/example/artifacts/2345') + out('artifact-digest', digest);
    for (const [contents, valid] of [
      [good, true], [out('artifact-id', '2345'), false], [good + out('danger', 'spoof'), false],
      [good + out('artifact-id', '4567'), false], [out('artifact-id', '1\nabc') + out('artifact-digest', digest), false],
    ]) {
      fs.writeFileSync(bundle, `if (process.env.INPUT_ARCHIVE !== 'true' || process.env['INPUT_INCLUDE-HIDDEN-FILES'] !== 'false') process.exit(1);
        require('node:fs').appendFileSync(process.env.GITHUB_OUTPUT, ${JSON.stringify(contents)})\n`);
      if (valid) assert.deepEqual(await invoke(bundle, {...f.env, INPUT_ARCHIVE: 'false', 'INPUT_INCLUDE-HIDDEN-FILES': 'true'}),
        {status: 'uploaded', id: '2345', digest});
      else await assert.rejects(invoke(bundle, f.env));
    }
    assert.equal(fs.readFileSync(f.env.GITHUB_OUTPUT, 'utf8'), '');
    assert.throws(() => checkedBundle(f.temp));
  } finally { f.close(); }
});
