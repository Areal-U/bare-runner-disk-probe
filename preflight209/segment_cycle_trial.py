"""Exercise the ordinary checkpoint close and resume with a small real Siso graph."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import checkpoint209 as checkpoint
import input_state
import relay_trial as fixture
import segment
import webp_cache_trial


def stage_inputs(siso):
    roots = input_state.checkpoint.ROOTS
    checkpoint.require(all(p.is_dir() and not p.is_symlink() and not any(p.iterdir()) for p in roots.values())
                       and segment.WORK.is_dir() and not any(segment.WORK.iterdir()),
                       'The ordinary-cycle fixture requires a fresh runner workspace')
    fixture.sources()
    source = roots['src']
    command = ['git', '-C', str(source)]
    # The source can be recreated independently in the next job, including the
    # actual detached Git HEAD that segment.prepare verifies.
    subprocess.run([*command, '-c', 'user.name=Checkpoint fixture', '-c', 'user.email=fixture@localhost',
                    '-c', 'commit.gpgsign=false', 'commit', '--allow-empty', '--quiet', '-m', 'fixed trial'],
                   env=os.environ | {'GIT_AUTHOR_DATE':'2001-01-01T00:00:00Z',
                                     'GIT_COMMITTER_DATE':'2001-01-01T00:00:00Z'}, check=True)
    subprocess.run([*command, 'checkout', '--quiet', '--detach', 'HEAD'], check=True)
    binary = source/'third_party/siso/cipd/siso'
    shutil.copy2(siso, binary)
    checkpoint.require(checkpoint.digest(binary) == fixture.SISO_SHA, 'Unexpected Siso in the ordinary-cycle trial')
    shutil.copyfile(fixture.HERE/'relay-trial-args.gn', Path('/exchange/args.gn'))
    os.chdir(source)
    return [str(binary), 'ninja', '-offline']


def close(siso):
    command = stage_inputs(siso)
    out, state, work = segment.OUT, segment.STATE, segment.WORK
    state.mkdir(parents=True)
    webp_cache_trial.produce(out)
    (out/'build.ninja').write_text(fixture.NINJA)
    shutil.copyfile('/exchange/args.gn', out/'args.gn')
    (state/'git-heads.json').write_bytes(checkpoint.encode(segment.adjust_git_inputs()))
    input_state.record(state/'inputs.gz')
    before = segment.plan(command)
    (work/'before.json').write_bytes(checkpoint.encode(before))
    (work/'graph').write_text(segment.graph.fixed_graph(out))
    completed = segment.graph.run(out, command, ['relay.o'], dry=False, isolated_logs=True)
    checkpoint.require(len(before) == 2 and set(completed) == {('relay.o',)},
                       'Expected one actual local compiler edge in a two-edge graph')
    # Only the outer controller stop is represented by this fixture. The file
    # state, graph, output bytes, archive, peer receiving it and restore are real.
    fs = out/'.siso_fs_state'
    controller = dict(format='bare-apk-trial', version=1, phase='seed', reason='output-limit',
                      target=fixture.TARGET, diagnostic_controller_fixture=True, failed_steps=[],
                      failed_step_count=0, forced_kill=False, ready_for_restore_test=True, artifact_ready=False,
                      command=['autoninja','-C','out/Bare','-j','2','-metrics_json',
                               '/exchange/slot209/siso-metrics-seed.json',fixture.TARGET],
                      close=dict(saved=True, journal_ready=False, errors=[],
                                 state=dict(size=fs.stat().st_size,sha256=checkpoint.digest(fs))))
    (work/'trial.json').write_bytes(checkpoint.encode(controller))
    segment.close(command=command)
    proof = json.loads((work/'proof.json').read_bytes())
    checkpoint.require((work/'kind').read_text() == 'checkpoint' and proof['before'] == 2
                       and proof['remaining'] == 1 and proof['next_has_headroom'],
                       'Ordinary close did not produce the expected checkpoint')
    archive = work/'next.tar.zst'
    record = fixture.normal.context() | dict(identity=checkpoint.identity(proof),
              proof_sha=checkpoint.digest(work/'proof.json'), bytes=archive.stat().st_size, sha256=checkpoint.digest(archive))
    print('R209_TRIAL_ORDINARY_CLOSE run=%d head=%s before=2 remaining=1 sha256=%s'
          % (proof['run'],proof['producer_sha'],record['sha256']), flush=True)
    return archive, record


def restore(siso, archive, manifest):
    command = stage_inputs(siso)
    work = segment.WORK
    shutil.move(str(archive), work/'parent.tar.zst')
    receipt = work/'parent.json'
    receipt.write_bytes(checkpoint.encode(manifest))
    segment.prepare(receipt, command=command)
    webp_cache_trial.verify(segment.OUT)
    before = json.loads((work/'before.json').read_bytes())
    proof = json.loads((segment.STATE/'proof.json').read_bytes())
    checkpoint.require(len(before) == proof['remaining'] == 1 and before[0][0] == [fixture.TARGET]
                       and checkpoint.identity(proof) == manifest['identity'],
                       'Ordinary prepare restored a different frontier or identity')
    print('R209_TRIAL_ORDINARY_RESTORE run=%d head=%s remaining=1 sha256=%s'
          % (proof['run'],proof['producer_sha'],manifest['sha256']), flush=True)
    return proof
