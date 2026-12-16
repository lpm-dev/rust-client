#!/usr/bin/env python3
"""Build and test the same Cargo selection on each Linux runner."""
import os
import re
import sys


def commands(mode, packages, partition):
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
        return [['cargo', 'nextest', 'run', *selection, '--no-run'], run + selection + options]
    if mode == 'pr-cli' and not {'lpm-cli', 'lpm-workflows'}.issubset(packages):
        raise ValueError('Missing CLI or workflow tests')
    selection.extend(['--features', 'lpm-cli/internal-test-sigstore-mock'])
    return [
        ['cargo', 'nextest', 'run', *selection, '--no-run'],
        ['scripts/ci/with-hermetic-workflow-cli.sh', '--prebuilt', *run, *selection,
         '--partition', partition, *options],
    ]


if __name__ == '__main__':
    build, run = commands(os.environ['MODE'], os.environ['PACKAGES'].split(), os.environ['PARTITION'])
    command = {'build': build, 'run': run}[sys.argv[1]]
    os.execvp(command[0], command)
