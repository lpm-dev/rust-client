import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('report_flaky_tests', ROOT / 'scripts/ci/report-flaky-tests.py')
report_flaky_tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report_flaky_tests)

REPORT = '''<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="4" failures="1" errors="0">
  <testsuite name="lpm-workflows::install" tests="4" failures="1" errors="0">
    <testcase name="steady" classname="lpm-workflows::install" time="0.5"/>
    <testcase name="races_once" classname="lpm-workflows::install" time="1.2">
      <flakyFailure message="assertion failed" type="test failure">first attempt failed</flakyFailure>
    </testcase>
    <testcase name="races_twice" classname="lpm-workflows::install" time="2.0">
      <flakyFailure type="test failure">attempt 1</flakyFailure>
      <flakyError type="test abort">attempt 2</flakyError>
    </testcase>
    <testcase name="fails" classname="lpm-workflows::install" time="0.9">
      <failure type="test failure">still failing</failure>
      <rerunFailure type="test failure">retry failed too</rerunFailure>
    </testcase>
  </testsuite>
</testsuites>
'''


class FlakyTestTests(unittest.TestCase):
    def run_report(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'junit.xml'
            path.write_text(text)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = report_flaky_tests.main([str(path)])
            return status, output.getvalue()

    def test_each_test_that_passed_on_retry_gets_a_warning(self):
        status, output = self.run_report(REPORT)
        self.assertEqual(status, 0)
        self.assertIn('::warning title=Flaky test::lpm-workflows::install races_once failed and passed on retry\n', output)
        self.assertIn('::warning title=Flaky test::lpm-workflows::install races_twice failed and passed on retries\n', output)
        self.assertIn('2 flaky test(s)', output)

    def test_steady_and_failing_tests_get_no_flaky_warning(self):
        _, output = self.run_report(REPORT)
        self.assertNotIn('steady', output)
        self.assertNotIn(' fails ', output)

    def test_a_missing_report_is_not_an_error(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(report_flaky_tests.main(['/nonexistent/junit.xml']), 0)
        self.assertIn('did not run', output.getvalue())

    def test_workflow_commands_in_names_are_escaped(self):
        report = REPORT.replace('name="races_once"', 'name="a%b&#10;c"')
        _, output = self.run_report(report)
        self.assertIn('a%25b%0Ac failed and passed on retry', output)


if __name__ == '__main__':
    unittest.main()
