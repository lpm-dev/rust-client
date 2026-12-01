#!/usr/bin/env python3
"""Annotate the run with every test nextest's JUnit report marks flaky.

The ci profile retries a failed test once. A test that then passes doesn't
fail the job, so without an annotation a real race would hide behind it.
"""
import sys
import xml.etree.ElementTree as ElementTree


def flaky_tests(report):
    """(binary, test, failed attempts) for each test that failed, then passed."""
    found = []
    for case in ElementTree.parse(report).getroot().iter('testcase'):
        attempts = case.findall('flakyFailure') + case.findall('flakyError')
        if attempts and case.find('failure') is None and case.find('error') is None:
            found.append((case.get('classname', ''), case.get('name', ''), len(attempts)))
    return found


def escape(text):
    return text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def main(arguments):
    if len(arguments) != 1:
        print('usage: report-flaky-tests.py <junit.xml>', file=sys.stderr)
        return 2
    try:
        found = flaky_tests(arguments[0])
    except FileNotFoundError:
        print(f'No JUnit report at {arguments[0]}; the tests did not run.')
        return 0
    for binary, test, failures in found:
        retries = 'retry' if failures == 1 else 'retries'
        print(f'::warning title=Flaky test::{escape(f"{binary} {test} failed and passed on {retries}")}')
    print(f'{len(found)} flaky test(s) in {arguments[0]}.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
