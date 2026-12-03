"""Match dispatch to a successful, immutable input or checkpoint review before binding a ticket."""
import json
import os
from pathlib import Path
import re
import subprocess

from checkpoint209 import require
from s5_recovery210 import REVIEW_REF, selector


REPO = 'Areal-U/bare-runner-disk-probe'
REPO_ID = 1450926240
OWNER_ID = 292261483
WORKFLOW = '.github/workflows/bare-checkpoint-transfer.yml'
INPUT_REVIEW = 'bare-personal-2.0.10-preflight.1'
CHECKPOINT_REVIEW = REVIEW_REF.removeprefix('refs/heads/')
TRANSPORT_REVIEW = 'Verify sealed S6 transfer and independent recovery with pinned clients'
QC_JOB = 'Verify APK acceptance on the production builder Python'
QC_STEP = 'Verify APK sealing and independent owner readback on the production builder Python'
SOURCE_REVIEW_RUN = 46828225693
ORIGINAL_HEAD = '4904bd12695f0e0c0bf8d858f15895e385ed8655'
INPUT_JOBS = {
    'Verify 2.0.10 inputs on a standard runner',
    'Issue finite reads of both verified Ubuntu inputs',
    'Restore and verify the sample on a fresh runner',
}
CHECKPOINT_JOBS = {
    'Verify original private checkpoint receipt',
    'Check the certified S5 and fixed build inputs',
    QC_JOB,
}


def get(path):
    raw = subprocess.check_output(['gh', 'api', f'repos/{REPO}/{path}'], timeout=40)
    return json.loads(raw)


def verify_run(run_id, head, branch, mode, expected_jobs, read=get):
    ref = read('git/ref/heads/' + branch)
    require(ref['ref'] == 'refs/heads/' + branch and ref['object']['type'] == 'commit'
            and ref['object']['sha'] == head, 'The reviewed branch moved')
    run = read(f'actions/runs/{run_id}')
    require(run['id'] == run_id and run['head_sha'] == head and run['head_branch'] == branch
            and run['run_attempt'] == 1 and run['actor']['id'] == OWNER_ID
            and run['repository']['id'] == run['head_repository']['id'] == REPO_ID
            and run['event'] == 'workflow_dispatch' and run['path'] == WORKFLOW
            and run['display_title'] == 'Bare Personal 2.0.10 ARM64 ' + mode
            and run['status'] == 'completed' and run['conclusion'] == 'success',
            'Wrong verification run, commit, dispatch, attempt or conclusion')
    page = read(f'actions/runs/{run_id}/attempts/1/jobs?per_page=100')
    jobs = page['jobs']
    require(0 < len(jobs) == page['total_count'] <= 100
            and len({job['id'] for job in jobs}) == len(jobs), 'Incomplete verification job inventory')
    passed = []
    for job in jobs:
        require(job['run_id'] == run_id and job['run_attempt'] == 1 and job['head_sha'] == head
                and job['status'] == 'completed' and job['conclusion'] in ('success', 'skipped'),
                'Unexpected verification job identity or result')
        if job['conclusion'] == 'success':
            required_step = {
                'Check the certified S5 and fixed build inputs': TRANSPORT_REVIEW,
                QC_JOB: QC_STEP,
            }.get(job['name'])
            if mode == 'verify-checkpoint' and required_step:
                steps = [s for s in job['steps'] if s['name'] == required_step]
                require(len(steps) == 1 and (steps[0]['status'], steps[0]['conclusion']) == ('completed', 'success'),
                        'Missing physical transport or APK check on the reviewed commit')
            passed.append(job['name'])
    require(len(passed) == len(expected_jobs) and set(passed) == expected_jobs,
            'Missing or duplicate physical verification job')
    print(f'Checked {mode} run {run_id}/1 on {head}: {len(passed)} successful jobs')


def main():
    env = os.environ
    inputs = json.loads(Path(env['GITHUB_EVENT_PATH']).read_bytes())['inputs']
    mode = inputs['mode']
    supplied = inputs.get('preflight_run_id') or ''
    require(env['GITHUB_REPOSITORY'] == REPO and env['GITHUB_RUN_ATTEMPT'] == '1'
            and env['GITHUB_EVENT_NAME'] == 'workflow_dispatch', 'Unexpected workflow invocation')
    require(selector(inputs.get('resume')), 'This review and production require the exact retained S5')
    if mode == 'verify-checkpoint':
        require(not supplied and env['GITHUB_REF'] == 'refs/heads/' + CHECKPOINT_REVIEW,
                'The S5 review must use the original source test')
        verify_run(SOURCE_REVIEW_RUN, ORIGINAL_HEAD, INPUT_REVIEW, 'verify-inputs', INPUT_JOBS)
        return
    require(mode == 'build-apk' and env['GITHUB_REF'] == 'refs/heads/bare-coexist-v2.0.10'
            and re.fullmatch(r'[1-9][0-9]{0,18}', supplied) and supplied != env['GITHUB_RUN_ID'],
            'Production must reference an earlier successful review')
    verify_run(int(supplied), env['GITHUB_SHA'], CHECKPOINT_REVIEW, 'verify-checkpoint', CHECKPOINT_JOBS)


if __name__ == '__main__':
    main()
