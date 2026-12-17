#!/usr/bin/env python3
"""Build and run each test binary on one Linux runner.

Refresh the estimates from full or merge queue runs with successful Linux jobs.
Download each run into a separate directory.

    gh run download RUN_ID --pattern 'junit-linux-workspace-*' --dir runs/RUN_ID
    python3 scripts/ci/workspace-tests.py timings runs/*

Only Cargo determines the inventory. New and short suites each weigh one second.
"""
import collections
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import xml.etree.ElementTree as ET


WEIGHTS = Path(__file__).with_name('linux-test-seconds.json')


def timings(reports, known=()):
    """Median summed test seconds per nextest binary across pairs of Linux JUnit reports."""
    if not reports or len(reports) % 2:
        raise ValueError('Expected both workspace reports for each run')
    known = set(known)
    samples = collections.defaultdict(list)
    for i in range(0, len(reports), 2):
        totals = collections.Counter()
        seen = set()
        for report in reports[i:i + 2]:
            root = ET.parse(report).getroot()
            if root.tag != 'testsuites' or root.get('failures') != '0' or root.get('errors') != '0':
                raise ValueError(f'Expected successful nextest results in {report}')
            if root.find('testsuite/testcase') is None:
                raise ValueError(f'No test cases in {report}')
            for suite in root.findall('testsuite'):
                name = suite.attrib['name']
                for case in suite.findall('testcase'):
                    key = (name, case.attrib['name'])
                    if key in seen:
                        raise ValueError(f'Workspace reports overlap at {key} in {report}')
                    seen.add(key)
                    totals[name] += float(case.attrib['time'])
        # Even a broad pr-cli selection omits lpm-env-ffi by construction.
        if ('lpm-env-ffi' in known and 'lpm-env-ffi' not in totals) or len(totals.keys() & known) < 0.9 * len(known):
            raise ValueError(f'Insufficient suite coverage in {reports[i:i + 2]} for a workspace refresh')
        for name, seconds in totals.items():
            samples[name].append(seconds)
    medians = {name: round(statistics.median(values)) for name, values in samples.items()}
    weights = {name: seconds for name, seconds in medians.items() if seconds > 1}
    if not weights:
        raise ValueError('No suites exceeded the default timing weight')
    return weights


def partitions(packages, weights):
    """Cargo selects every matching --test name, even across package boundaries."""
    flags = [['--lib'], ['--bins']]
    loads = [0, 0]
    tests = collections.Counter()
    cli = set()
    for package in packages:
        owner = package['name']
        for target in package['targets']:
            kind, name = target['kind'], target['name']
            if not target['test'] and kind in (['example'], ['bench'], ['custom-build']):
                continue
            if not target['test'] or target.get('required-features'):
                return None
            if kind == ['test']:
                if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_-]*', name):
                    return None
                tests[name] += weights.get(f'{owner}::{name}', 1)
                if owner == 'lpm-cli':
                    cli.add(name)
            elif kind == ['bin']:
                loads[1] += weights.get(f'{owner}::bin/{name}', 1)
            elif kind and set(kind) <= {'lib', 'rlib', 'cdylib', 'staticlib', 'dylib', 'proc-macro'}:
                loads[0] += weights.get(owner, 1)
            else:
                return None

    # An integration test from lpm-cli makes Cargo build the real executable
    # that with-hermetic-workflow-cli.sh stages on each runner.
    if len(cli) < 2 or not all(loads):
        return None

    def assign(index, name):
        flags[index].extend(['--test', name])
        loads[index] += tests.pop(name)

    for index, name in enumerate(sorted(cli, key=lambda n: (tests[n], n))[:2]):
        assign(index, name)
    for name in sorted(tests, key=lambda n: (-tests[n], n)):
        assign(0 if loads[0] <= loads[1] else 1, name)
    return flags


def commands(mode, packages, partition, inventory, weights):
    if partition not in (1, 2) or (mode == 'pr-leaf' and partition != 1):
        raise ValueError('Invalid Linux test partition')
    selection = ['--locked']
    if mode in ('pr-cli', 'pr-leaf'):
        if not packages or not all(re.fullmatch('lpm-[a-z0-9-]+', name) for name in packages):
            raise ValueError('Missing or invalid PR package selection')
        for name in packages:
            selection.extend(['-p', name])
    elif mode in ('pr', 'queue', 'full'):
        selection.append('--workspace')
    else:
        raise ValueError(f'Unexpected workspace mode {mode!r}')

    run = ['python3', 'scripts/ci/nextest-run.py']
    options = ['--no-fail-fast', '--status-level', 'slow', '--final-status-level', 'fail']
    if mode == 'pr-leaf':
        if 'lpm-cli' in packages or 'lpm-workflows' in packages:
            raise ValueError('CLI workflows require a feature-built binary')
        return [['cargo', 'nextest', 'run', *selection, '--no-run'], run + selection + options, None]
    if mode == 'pr-cli' and not {'lpm-cli', 'lpm-workflows'}.issubset(packages):
        raise ValueError('Missing CLI or workflow tests')
    selection.extend(['--features', 'lpm-cli/internal-test-sigstore-mock'])
    if mode == 'pr-cli':
        inventory = [p for p in inventory if p['name'] in packages]
    parts = partitions(inventory, weights)
    examples = None
    if parts is None:
        options = ['--partition', f'hash:{partition}/2', *options]
    else:
        # Explicit test targets drop Cargo's default example links. nextest
        # --examples would instead build them as test harnesses.
        if partition == 1 and any(t['kind'] == ['example'] for p in inventory for t in p['targets']):
            examples = ['cargo', 'build', '--profile', 'test', '--examples', *selection]
        selection.extend(parts[partition - 1])
    return [
        ['cargo', 'nextest', 'run', *selection, '--no-run'],
        ['scripts/ci/with-hermetic-workflow-cli.sh', '--prebuilt', *run, *selection, *options],
        examples,
    ]


def main(action, *paths):
    if action == 'timings':
        reports = [Path(run) / f'junit-linux-workspace-{part}' / 'junit.xml'
                   for run in paths for part in (1, 2)]
        updated = timings(reports, json.loads(WEIGHTS.read_text()))
        WEIGHTS.write_text(json.dumps(updated, sort_keys=True, indent=2) + '\n')
        return
    mode = os.environ['MODE']
    inventory = []
    if mode != 'pr-leaf':
        metadata = subprocess.check_output(['cargo', 'metadata', '--locked', '--offline', '--no-deps',
                                            '--format-version=1'])
        inventory = json.loads(metadata)['packages']
    build, run, examples = commands(mode, os.environ['PACKAGES'].split(), int(os.environ['PARTITION']),
                                    inventory, json.loads(WEIGHTS.read_text()))
    if action == 'build' and mode != 'pr-leaf':
        if '--partition' in run:
            print('::notice::Unsupported Cargo targets require full builds with nextest hash partitions', flush=True)
        else:
            print(f"Building {build.count('--test')} integration target names and "
                  f"{'library' if '--lib' in build else 'binary'} unit tests", flush=True)
        if examples:
            subprocess.run(examples, check=True)
    command = {'build': build, 'run': run}[action]
    os.execvp(command[0], command)


if __name__ == '__main__':
    main(*sys.argv[1:])
