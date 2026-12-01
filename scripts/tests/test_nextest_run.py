import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('nextest_run', ROOT / 'scripts/ci/nextest-run.py')
nextest_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nextest_run)


class NextestRunTests(unittest.TestCase):
    def run_wrapper(self, nextest_status, arguments=('--locked', '-E', 'test(a b)')):
        with tempfile.TemporaryDirectory() as directory:
            environment = {'CARGO_TARGET_DIR': directory, 'NEXTEST_PROFILE': 'ci'}
            report = Path(directory) / 'nextest' / 'ci' / 'junit.xml'
            report.parent.mkdir(parents=True)
            report.write_text('<testsuites/>')
            calls = []

            def run(command):
                calls.append(command)
                if command[:3] == ['cargo', 'nextest', 'run']:
                    self.assertFalse(report.exists(), "the last run's report must be gone before nextest runs")
                    return nextest_status
                return 0

            status = nextest_run.main(list(arguments), environment, run)
            return status, calls, report

    def test_the_wrapper_keeps_nextests_status(self):
        for nextest_status in (0, 4, 100):
            with self.subTest(status=nextest_status):
                self.assertEqual(self.run_wrapper(nextest_status)[0], nextest_status)

    def test_arguments_reach_nextest_unchanged(self):
        _, calls, _ = self.run_wrapper(0)
        self.assertEqual(calls[0], ['cargo', 'nextest', 'run', '--locked', '-E', 'test(a b)'])

    def test_retried_tests_are_reported_after_every_run(self):
        _, calls, report = self.run_wrapper(100)
        self.assertEqual(calls[1][1:], [str(ROOT / 'scripts/ci/report-flaky-tests.py'), str(report)])

    def test_the_report_follows_the_target_directory_and_profile(self):
        self.assertEqual(nextest_run.report_path({}), Path('target/nextest/default/junit.xml'))
        self.assertEqual(nextest_run.report_path({'CARGO_TARGET_DIR': '/t', 'NEXTEST_PROFILE': 'ci'}),
                         Path('/t/nextest/ci/junit.xml'))


if __name__ == '__main__':
    unittest.main()
