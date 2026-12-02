"""Run the tests for the Bare Personal 2.0.10 workflow from the repository root.

    python3 preflight209/suite210.py -v

All test modules in this directory are discovered except the named historical
replays below. Those tests require the workflow, claim format and recovery
selectors from the 2.0.9 production commit. To replay them, check out
a35fd39e8cca733edb79f6f6738022b27537acac (bare-coexist-v2.0.9) and run
`python3 -m unittest discover -s preflight209` there.

https://github.com/Areal-U/bare-runner-disk-probe/tree/a35fd39e8cca733edb79f6f6738022b27537acac/preflight209
"""
from pathlib import Path
import unittest


HISTORICAL = {
    # One-use replacements following a precompile failure or unpublished checkpoint.
    'test_precompile_cold', 'test_unpublished_cold', 'test_preserved_cold',
    # Exceptional replacements of the already consumed S1 and S2 claims.
    'test_failed_restore', 'test_failed_s2_restore',
    # Private predecessor reads for three exact immutable 2.0.9 manifests.
    'test_private_continuation', 'test_private_s2_continuation', 'test_private_s6_continuation',
    # Removed diagnostic release and owner-key/terminal exercises.
    'test_terminal_trial', 'test_receive_trial_terminal',
}


def load_tests(loader, tests, pattern):
    modules = sorted(p.stem for p in Path(__file__).parent.glob('test_*.py') if p.stem not in HISTORICAL)
    return loader.loadTestsFromNames(modules)


if __name__ == '__main__':
    unittest.main()
