#!/usr/bin/env python3
"""Run `cargo nextest run` with the given arguments, then annotate the run with
every test that failed and passed on its retry, and exit with nextest's status.

Each nextest run overwrites the profile's JUnit report, so a job that runs
nextest several times needs the report read after each run. The wrapper is
Python, not a shell script, so on Windows the tests keep the environment of
the step's own shell: under Git Bash, Windows sandbox tests whose helper
starts scripts as another identity failed.
"""
import os
from pathlib import Path
import subprocess
import sys


def report_path(environment):
    target = environment.get('CARGO_TARGET_DIR') or 'target'
    return Path(target) / 'nextest' / (environment.get('NEXTEST_PROFILE') or 'default') / 'junit.xml'


def main(arguments, environment=os.environ, run=subprocess.call):
    report = report_path(environment)
    report.unlink(missing_ok=True)
    status = run(['cargo', 'nextest', 'run', *arguments])
    reporter = Path(__file__).with_name('report-flaky-tests.py')
    run([sys.executable, str(reporter), str(report)])
    return status


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
