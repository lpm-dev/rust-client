import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('workspace_tests', Path(__file__).resolve().parents[1] / 'ci/workspace-tests.py')
workspace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workspace)


def target(name, kind='test', **kwargs):
    return {'name': name, 'kind': [kind], 'test': True, **kwargs}


PACKAGES = [
    {'name': 'lpm-cli', 'targets': [target('lpm_cli', 'lib'), target('lpm-rs', 'bin'),
                                    target('prompt'), target('config')]},
    {'name': 'lpm-workflows', 'targets': [target('install'), target('publish'), target('new')]},
    {'name': 'lpm-extra', 'targets': [target('install'), target('other'), target('ffi', 'staticlib')]},
]


def tests(command):
    return [command[i + 1] for i, arg in enumerate(command) if arg == '--test']


class WorkspaceCommands(unittest.TestCase):
    def test_full_runs_compile_each_target_once_and_run_the_same_selection_with_the_staged_cli(self):
        for mode in ('pr', 'queue', 'full'):
            selections = []
            for part in (1, 2):
                build, run, _ = workspace.commands(mode, ['lpm-foo'], part, PACKAGES, {})
                self.assertEqual(build[:7], ['cargo', 'nextest', 'run', '--locked', '--workspace',
                                             '--features', 'lpm-cli/internal-test-sigstore-mock'])
                self.assertEqual(build[-1], '--no-run')
                self.assertEqual(run[:4], ['scripts/ci/with-hermetic-workflow-cli.sh', '--prebuilt',
                                           'python3', 'scripts/ci/nextest-run.py'])
                self.assertEqual(build[3:-1], run[4:-5])
                self.assertEqual(run[-5:], ['--no-fail-fast', '--status-level', 'slow', '--final-status-level', 'fail'])
                self.assertNotIn('--partition', run)
                self.assertTrue({'prompt', 'config'} & set(tests(build)))
                selections.extend(build[7:-1])
            self.assertCountEqual(selections, ['--lib', '--bins'] + ['--test'] * 6 +
                                  ['prompt', 'config', 'install', 'publish', 'new', 'other'])

    def test_examples_link_as_executables_once_and_only_for_selected_packages(self):
        inventory = PACKAGES + [{'name': 'lpm-demo', 'targets': [target('hello', 'example', test=False)]}]
        cli = ['lpm-cli', 'lpm-workflows']
        for mode, selected in [('full', []), ('pr-cli', cli + ['lpm-demo']), ('pr-cli', cli)]:
            for part in (1, 2):
                build, run, examples = workspace.commands(mode, selected, part, inventory, {})
                self.assertNotIn('--examples', build + run)
                if part == 1 and selected != cli:
                    self.assertEqual(examples, ['cargo', 'build', '--profile', 'test', '--examples',
                                                *build[3:build.index('--lib')]])
                else:
                    self.assertIsNone(examples)

    def test_heavy_suites_split_even_when_they_share_a_target_name_across_packages(self):
        weights = {'lpm-extra::install': 90, 'lpm-workflows::publish': 91,
                   'lpm-workflows::new': 10, 'lpm-workflows::deleted': 500}
        parts = workspace.partitions(PACKAGES, weights)
        self.assertEqual(parts, workspace.partitions(list(reversed(PACKAGES)), weights))
        for part in parts:
            self.assertEqual(len(set(tests(part)) & {'install', 'publish'}), 1)
            self.assertNotIn('deleted', part)
        self.assertIn('new', next(part for part in parts if 'install' in part))

    def test_cli_pr_selects_only_its_packages_and_counts_the_cli_binary_test_time(self):
        selected = ['lpm-cli', 'lpm-workflows']
        for part in (1, 2):
            weights = {'lpm-cli::bin/lpm-rs': 400, 'lpm-workflows::install': 350}
            build, run, _ = workspace.commands('pr-cli', selected, part, PACKAGES, weights)
            self.assertEqual(build[3:8], ['--locked', '-p', 'lpm-cli', '-p', 'lpm-workflows'])
            self.assertEqual(build[3:-1], run[4:-5])
            self.assertNotIn('other', run)
            self.assertNotEqual('--bins' in run, 'install' in run)

    def test_unusual_targets_use_the_complete_default_build_and_complementary_test_filters(self):
        for extra in [target('demo', 'example'), target('opt', **{'required-features': ['opt']}),
                      target('custom', 'unknown'), target('wild*')]:
            packages = PACKAGES + [{'name': 'lpm-new', 'targets': [extra]}]
            for part in (1, 2):
                build, run, examples = workspace.commands('queue', [], part, packages, {})
                self.assertIsNone(examples)
                self.assertEqual(build[7:], ['--no-run'])
                self.assertEqual(run[-7:-5], ['--partition', f'hash:{part}/2'])

    def test_leaf_pr_runs_once_without_requiring_a_cli(self):
        build, run, examples = workspace.commands('pr-leaf', ['lpm-env-ffi'], 1, [], {})
        self.assertIsNone(examples)
        self.assertIn('lpm-env-ffi', run)
        self.assertEqual(build[3:-1], run[2:run.index('--no-fail-fast')])
        self.assertNotIn('--partition', run)
        self.assertNotIn('--features', run)

    def test_missing_or_malformed_selections_fail_closed(self):
        for mode, packages, part in [('pr-cli', [], 1), ('pr-cli', ['lpm-cli'], 1),
                                     ('pr-leaf', ['lpm-workflows'], 1), ('pr-leaf', ['--exclude'], 1),
                                     ('pr-leaf', ['lpm-x\n'], 1), ('follow', [], 1), ('queue', [], 3),
                                     ('pr-leaf', ['lpm-env-ffi'], 2)]:
            with self.assertRaises(ValueError):
                workspace.commands(mode, packages, part, PACKAGES, {})

    def test_baseline_assigns_positive_whole_seconds_and_omits_one_second_defaults(self):
        weights = json.loads(workspace.WEIGHTS.read_text())
        self.assertTrue(weights)
        self.assertTrue(all(type(t) is int and t > 1 for t in weights.values()))

    def test_incomplete_reports_cannot_replace_the_baseline_with_empty_weights(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'empty.xml'
            path.write_text('<testsuites failures="0" errors="0"/>')
            with self.assertRaises(ValueError):
                workspace.timings([path, path])

    def test_timings_sum_both_reports_before_taking_the_median_across_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            files = []
            for i, seconds in enumerate([3, 4, 1, 5, 100, 7]):
                path = Path(directory) / str(i)
                path.write_text(f'<testsuites failures="0" errors="0"><testsuite name="lpm-cli">'
                                f'<testcase time="{seconds}"/><testcase time="0.5"/></testsuite></testsuites>')
                files.append(path)
            self.assertEqual(workspace.timings(files), {'lpm-cli': 8})
            with self.assertRaises(ValueError):
                workspace.timings(files[:-1])
            files[0].write_text('<testsuites failures="1" errors="0"/>')
            with self.assertRaises(ValueError):
                workspace.timings(files)
