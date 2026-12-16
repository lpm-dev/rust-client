import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('workspace_tests', Path(__file__).resolve().parents[1] / 'ci/workspace-tests.py')
workspace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workspace)


class WorkspaceCommands(unittest.TestCase):
    def test_queue_and_full_runs_ignore_any_pr_selection_and_use_every_package(self):
        for mode in ('pr', 'queue', 'full'):
            for partition in ('hash:1/2', 'hash:2/2'):
                build, run = workspace.commands(mode, ['lpm-foo'], partition)
                selection = ['--locked', '--workspace', '--features', 'lpm-cli/internal-test-sigstore-mock']
                self.assertEqual(build, ['cargo', 'nextest', 'run', *selection, '--no-run'])
                self.assertEqual(run, ['scripts/ci/with-hermetic-workflow-cli.sh', '--prebuilt', 'python3',
                                       'scripts/ci/nextest-run.py', *selection, '--partition', partition,
                                       '--no-fail-fast', '--status-level', 'slow', '--final-status-level', 'fail'])

    def test_cli_pr_builds_the_same_targets_it_runs_with_the_staged_cli(self):
        build, run = workspace.commands('pr-cli', ['lpm-cli', 'lpm-workflows', 'lpm-linker'], 'hash:1/2')
        self.assertEqual(build[3:-1], run[4:run.index('--partition')])
        self.assertIn('lpm-linker', build)
        self.assertIn('--prebuilt', run)

    def test_leaf_pr_runs_once_without_requiring_a_cli(self):
        build, run = workspace.commands('pr-leaf', ['lpm-env-ffi'], 'hash:1/2')
        self.assertIn('lpm-env-ffi', run)
        self.assertEqual(build[3:-1], run[2:run.index('--no-fail-fast')])
        self.assertNotIn('--partition', run)
        self.assertNotIn('--features', run)

    def test_missing_or_malformed_selections_fail_closed(self):
        for mode, packages in [('pr-cli', []), ('pr-cli', ['lpm-cli']), ('pr-leaf', ['lpm-workflows']),
                               ('pr-leaf', ['--exclude']), ('pr-leaf', ['lpm-x\n']), ('follow', [])]:
            with self.assertRaises(ValueError):
                workspace.commands(mode, packages, '')
