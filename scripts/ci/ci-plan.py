#!/usr/bin/env python3
"""Decide what a CI run tests, wait on a stack's top in the merge queue, and
give the one verdict branch protection requires.

  plan     picks the run's mode from its event and writes the job switches
  cancel   cancels the runs of a queue entry's dead merge groups
  follow   waits for the CI gate of the build a stack member follows
  verdict  passes only when every job the mode needs succeeded, or never got a
           runner and its retry did, and none failed; a following stack
           member first waits for the build it follows

Modes:
  pr          a pull request: full tier unless only docs or known crate sources changed
  pr-docs     a pull request that changes only documentation files
  queue       a merge queue entry: the pull request tier and the platform tier
  queue-docs  a merge queue entry whose diff against main changes only docs
  follow      a stack member with a higher member being built behind it: the
              queue builds every entry, and the higher build holds this one's
              commits, so the gate waits for its verdict instead of building, and
              gives its own straight after the queue still shows that build
  mirror      a push to main of a commit the merge queue built and passed: only
              the post-merge jobs; the daily run refreshes main's caches
  push-docs   a push to main whose diff changes only docs on top of a commit
              that already passed the CI gate on main
  full        any other run on main: every tier
  frozen      a merge queue entry queued while MERGE_FREEZE is set: fails.
              GitHub reads repository variables when a run is queued, so entries
              already building when it is set can still land
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

from github_api import github

GATE = 'CI gate'
TIER = frozenset({
    'release-check', 'lint', 'musl', 'experimental-http3', 'workspace-tests',
    'special-tests', 'macos-build-checks', 'wiping-allocator-miri',
    'engine-compatibility', 'windows-platform-backends', 'windows-clippy',
})
PLATFORM = frozenset({'windows-filesystem', 'macos-workspace-tests'})
POST_MERGE = frozenset({'audit-fixtures'})

# GitHub sometimes finds no macOS runner for a job and gives up on it. Each of
# these jobs has a twin that runs once more in the same run when that
# happened, so a shortage costs a second wait instead of the queue entry.
RETRIED_BY = {
    'macos-build-checks': 'macos-build-checks-retry',
    'macos-workspace-tests': 'macos-workspace-tests-retry',
}
# The name the jobs API gives each retried job's first attempt.
FIRST_ATTEMPT = {
    'macos-build-checks': 'macOS clippy, release warnings, keychain and app bundle checks',
    'macos-workspace-tests': 'macos-workspace-tests / macOS workspace tests (focused)',
}

EXPECTED = {
    'pr': TIER,
    'pr-cli': TIER - {'wiping-allocator-miri', 'engine-compatibility'},
    'pr-leaf': frozenset({'lint', 'workspace-tests', 'wiping-allocator-miri', 'engine-compatibility',
                          'macos-build-checks', 'windows-clippy'}),
    'pr-docs': frozenset(),
    'queue': TIER | PLATFORM,
    'queue-docs': frozenset(),
    'follow': frozenset(),
    'mirror': POST_MERGE,
    'push-docs': frozenset(),
    'full': TIER | PLATFORM | POST_MERGE,
    'frozen': frozenset(),
}

# Entries the queue is building, or has locked to merge once their build
# passed. A member follows only one of these: a member still waiting for a
# build slot would not report before the follower's own wait ran out.
BUILDING = frozenset({'AWAITING_CHECKS', 'MERGEABLE', 'LOCKED'})

SHA_PATTERN = re.compile(r'[0-9a-f]{40}')
ZERO_SHA = '0' * 40
# GitHub's compare endpoint caps `files` at 300 entries; fail closed at the limit.
COMPARE_FILE_LIMIT = 300
DOC_PATH = re.compile(
    r'(?:README|SECURITY|CONTRIBUTING|CHANGELOG|AGENTS|CLAUDE|RUST_CLIENT_DEFAULTS)\.md'
    r'|(?:docs|AGENTS)/(?:[^/.\r\n\0][^/\r\n\0]*/)*[^/.\r\n\0][^/\r\n\0]*\.md'
)
QUEUE_REF = re.compile(r'(?:^|/)gh-readonly-queue/[^/]+/pr-(\d+)-[0-9a-f]{40}$')

PLAN_BUDGET_SECONDS = 180


def queue_pull_number(head_ref):
    """The pull request number in a merge group's head ref."""
    match = QUEUE_REF.search(head_ref or '')
    if not match:
        raise ValueError(f'not a merge queue ref: {head_ref!r}')
    return int(match.group(1))


def stack_top(entries, number, base_branch):
    """The highest entry of `number`'s stack queued behind it that the queue is
    building, or None when there is none and `number` builds for itself.

    A stack member's base is the branch of the member below it, so the stack
    above an entry is the chain of later entries each based on the one before.
    The queue builds only its first few entries at once, so the member to
    follow is the highest one being built, not necessarily the stack's top: a
    top still waiting for a build slot would not report in time. Only this
    repository's branches form a stack: a fork's branch can share a name with
    one of ours, and the queue's own branch is every stack's base.
    """
    def own(entry):
        pull = entry.get('pullRequest') or {}
        return bool(pull) and not pull.get('isCrossRepository') and pull.get('headRefName') != base_branch

    def building(entry):
        return entry.get('state') in BUILDING and bool((entry.get('headCommit') or {}).get('oid'))

    current = next((entry for entry in entries if (entry.get('pullRequest') or {}).get('number') == number), None)
    if current is None or not own(current):
        return None
    chain = {number}
    followed = None
    while True:
        above = [
            entry for entry in entries
            if own(entry)
            and entry['pullRequest']['baseRefName'] == current['pullRequest']['headRefName']
            and entry['position'] > current['position']
            and entry['pullRequest']['number'] not in chain
        ]
        if not above:
            return followed
        current = min(above, key=lambda entry: entry['position'])
        chain.add(current['pullRequest']['number'])
        if not building(current):
            return followed
        followed = current


def is_doc_path(path):
    return isinstance(path, str) and bool(DOC_PATH.fullmatch(path))


def docs_only_paths(paths):
    return bool(paths) and all(is_doc_path(path) for path in paths)


def mode_for(event, freeze=False, queue_top=None, passed_in_queue=False, docs_only=False):
    """The run's mode, from facts the caller looked up."""
    if event == 'pull_request':
        return 'pr'
    if event == 'merge_group':
        if freeze:
            return 'frozen'
        if queue_top is not None:
            return 'follow'
        return 'queue-docs' if docs_only else 'queue'
    if event == 'push':
        if docs_only:
            return 'push-docs'
        if passed_in_queue:
            return 'mirror'
    return 'full'


def select_pr(paths, metadata):
    """Unknown inputs and changes to the graph itself keep the full PR tier."""
    if not paths:
        return 'pr', []
    sources = [path for path in paths if not is_doc_path(path)]
    if not sources:
        return 'pr-docs', []
    root = Path(metadata['workspace_root'])
    owners, consumers = {}, {}
    for package in metadata['packages']:
        name = package['name']
        if not re.fullmatch(r'lpm-[a-z0-9-]+', name):
            return 'pr', []
        directory = Path(package['manifest_path']).parent.relative_to(root)
        owners[str(directory)] = name
        for dependency in package['dependencies']:
            consumers.setdefault(dependency['name'], set()).add(name)

    affected = set()
    for source in sources:
        # The lpm-env tests compile this file through #[path] without depending on lpm-vault.
        if source == 'crates/lpm-vault/src/freed_memory_probe.rs':
            return 'pr', []
        match = re.fullmatch(r'(crates/lpm-[a-z0-9-]+|tests/(?:integration|workflows))/(?:src|tests)/.+\.rs', source)
        if not match or match[1] not in owners:
            return 'pr', []
        affected.add(owners[match[1]])

    if affected & {'lpm-windows-bindgen', 'lpm-pg-broker'}:
        return 'pr', []
    # Inventory tests read workspace sources, and workflow tests execute lpm-rs
    # without a Cargo dependency on the CLI.
    affected.add('lpm-integration-tests')
    consumers.setdefault('lpm-cli', set()).add('lpm-workflows')
    consumers.setdefault('lpm-workflows', set()).add('lpm-cli')
    pending = list(affected)
    while pending:
        new = consumers.get(pending.pop(), set()) - affected
        affected.update(new)
        pending.extend(new)
    # The production_clients tests scan all crates. Running them does not
    # mean every consumer of lpm-http changed.
    affected.add('lpm-http')
    if 'lpm-cli' in affected:
        if affected & {'lpm-env-ffi', 'lpm-env-companion', 'lpm-env-backup'}:
            return 'pr', []
        return 'pr-cli', sorted(affected)
    return 'pr-leaf', sorted(affected)


def pull_request_plan(base):
    if not SHA_PATTERN.fullmatch(base):
        return 'pr', []
    try:
        def read(*args):
            return subprocess.check_output(args, text=True, timeout=45)
        if read('git', 'rev-parse', 'HEAD^1').strip() != base:
            return 'pr', []
        raw_paths = read('git', 'diff', '--name-only', '-z', '--no-renames', base, 'HEAD', '--')
        paths = raw_paths.rstrip('\0').split('\0') if raw_paths else []
        if not paths:
            return 'pr', []
        if docs_only_paths(paths):
            return 'pr-docs', []
        metadata = json.loads(read('cargo', 'metadata', '--locked', '--offline', '--no-deps', '--format-version=1'))
        return select_pr(paths, metadata)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        print('::warning::Could not classify the pull request. Running the full PR tier.')
        return 'pr', []


def switches(mode):
    """Which job groups run in `mode`."""
    expected = EXPECTED[mode]
    return {
        'tier': 'release-check' in expected,
        'platform': bool(expected & PLATFORM),
        'post_merge': bool(expected & POST_MERGE),
    }


def excusable(needs):
    """The retried jobs a retry could excuse: GitHub reported the first attempt
    `abandoned`, a result its documentation doesn't list, and the retry
    passed."""
    return [
        job for job, retry in RETRIED_BY.items()
        if (needs.get(job) or {}).get('result') == 'abandoned'
        and (needs.get(retry) or {}).get('result') == 'success'
    ]


def unstarted_jobs(needs, api, run_id):
    """The excusable jobs whose first attempt the jobs API shows GitHub gave up
    on without ever giving it a runner. A runner lost after taking its job
    leaves the job abandoned and its outputs unset too, but the API still
    names that runner and the steps it ran."""
    candidates = excusable(needs)
    if not candidates:
        return frozenset()
    jobs, page = [], 1
    while True:
        batch = api('GET', f'repos/{{repo}}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}').get('jobs', [])
        jobs += batch
        if len(batch) < 100:
            break
        page += 1

    def never_ran(name):
        attempts = [job for job in jobs if job.get('name') == name]
        return (len(attempts) == 1 and attempts[0].get('conclusion') == 'cancelled'
                and attempts[0].get('runner_id') == 0 and attempts[0].get('steps') == [])
    return frozenset(job for job in candidates if never_ran(FIRST_ATTEMPT[job]))


def verdict(mode, needs, unstarted=frozenset()):
    """The reasons the gate fails; empty when it passes. A job in `unstarted`
    that GitHub abandoned is excused when its retry passed."""
    problems = []
    plan = (needs.get('plan') or {}).get('result')
    if plan != 'success':
        problems.append(f'plan: {plan}')
    expected = EXPECTED.get(mode)
    if expected is None:
        problems.append(f'unknown mode {mode!r}')
        expected = frozenset()
    if mode == 'frozen':
        problems.append('MERGE_FREEZE is set, so the merge queue lands nothing until it is cleared')
    for job in sorted(expected - needs.keys()):
        problems.append(f'{job}: not among the gate\'s needs')
    for job in sorted(needs):
        if job == 'plan':
            continue
        result = (needs[job] or {}).get('result')
        if job in expected and result != 'success':
            if job in unstarted and job in excusable(needs):
                continue
            problems.append(f'{job}: {result}')
        elif job not in expected and result not in ('success', 'skipped'):
            problems.append(f'{job}: {result}')
    return problems


def latest_gate(check_runs):
    """The newest CI gate check run that GitHub Actions reported, or None."""
    gates = [
        run for run in check_runs
        if run.get('name') == GATE and (run.get('app') or {}).get('slug') == 'github-actions'
    ]
    return max(gates, key=lambda run: run['id']) if gates else None


# Jobs that run only when a queue run builds its own commit. A following
# member's run skips them, so their success is the evidence mirror mode needs.
BUILD_EVIDENCE = ('Lint', 'windows-filesystem / Windows filesystem release gate')


def built_in_queue(jobs):
    """Whether a queue run's jobs show it built its own commit and passed:
    its gate passed and so did a pull request tier job and a platform tier
    job, which a following member's run skips."""
    by_name = {job.get('name'): job.get('conclusion') for job in jobs}
    return by_name.get(GATE) == 'success' and all(by_name.get(name) == 'success' for name in BUILD_EVIDENCE)


QUEUE_QUERY = '''
query($owner: String!, $name: String!, $branch: String!) {
  repository(owner: $owner, name: $name) {
    mergeQueue(branch: $branch) {
      entries(first: 100) {
        nodes {
          position state headCommit { oid }
          pullRequest { number headRefName baseRefName isCrossRepository }
        }
      }
    }
  }
}
'''

PULL_QUERY = '''
query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) { pullRequest(number: $number) { merged } }
}
'''


def graphql(api, repository, query, pause=time.sleep, attempts=5, deadline=None, clock=time.monotonic, **variables):
    """Run a GraphQL query, retrying the errors GitHub reports in a successful
    response for rate limits and server-side timeouts."""
    owner, name = repository.split('/')
    for attempt in range(attempts):
        data = api('POST', 'graphql', {'query': query, 'variables': {'owner': owner, 'name': name, **variables}})
        errors = data.get('errors')
        if not errors:
            return data.get('data') or {}
        transient = all(
            error.get('type') == 'RATE_LIMITED' or 'something went wrong' in error.get('message', '').lower()
            or 'timeout' in error.get('message', '').lower()
            for error in errors)
        if not transient or attempt == attempts - 1:
            raise SystemExit(f'GraphQL query failed: {errors}')
        wait = 2 ** attempt * 5
        if deadline is not None and clock() + wait + 30 > deadline:
            raise SystemExit(f'GraphQL query failed: {errors}, and no time is left to retry')
        print(f'GraphQL query: retrying in {wait}s after {errors}', file=sys.stderr)
        pause(wait)
    raise AssertionError('unreachable')


def queue_entries(api, repository, branch, deadline=None):
    queue = graphql(api, repository, QUEUE_QUERY, deadline=deadline, branch=branch).get('repository', {}).get('mergeQueue') or {}
    return (queue.get('entries') or {}).get('nodes') or []


def compare_docs_only(api, base_sha, head_sha):
    """Whether `head_sha` is strictly ahead of `base_sha` and changes only docs."""
    if not (SHA_PATTERN.fullmatch(base_sha or '') and SHA_PATTERN.fullmatch(head_sha or '')):
        return False
    if base_sha == ZERO_SHA or base_sha == head_sha:
        return False
    data = api('GET', f'repos/{{repo}}/compare/{base_sha}...{head_sha}?per_page=1')
    if (data.get('status') != 'ahead'
            or data.get('behind_by') != 0
            or (data.get('merge_base_commit') or {}).get('sha') != base_sha):
        return False
    files = data.get('files')
    if not isinstance(files, list) or not files or len(files) >= COMPARE_FILE_LIMIT:
        return False
    paths = []
    for item in files:
        if not isinstance(item, dict):
            return False
        filename = item.get('filename')
        if not isinstance(filename, str) or not filename:
            return False
        paths.append(filename)
        previous = item.get('previous_filename')
        if previous is not None:
            if not isinstance(previous, str) or not previous:
                return False
            paths.append(previous)
    return docs_only_paths(paths)


def passed_on_main(api, sha, branch='main'):
    """Whether a push run of ci.yml on `branch` passed the CI gate for `sha`."""
    query = urllib.parse.urlencode({'event': 'push', 'branch': branch, 'head_sha': sha, 'per_page': 20})
    for run in api('GET', f'repos/{{repo}}/actions/workflows/ci.yml/runs?{query}').get('workflow_runs', []):
        if run.get('head_sha') != sha or run.get('head_branch') != branch or run.get('event') != 'push':
            continue
        attempt = run.get('run_attempt')
        if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt <= 0:
            continue
        jobs, page = [], 1
        while True:
            batch = api('GET', f'repos/{{repo}}/actions/runs/{run["id"]}/attempts/{attempt}/jobs?per_page=100&page={page}').get('jobs', [])
            jobs += batch
            if len(batch) < 100:
                break
            page += 1
        gates = [job for job in jobs if job.get('name') == GATE]
        if (len(gates) == 1 and gates[0].get('status') == 'completed'
                and gates[0].get('conclusion') == 'success' and gates[0].get('head_sha') == sha):
            return True
    return False


def passed_in_queue(api, sha):
    """Whether a merge queue run built this commit itself and passed. The run
    may still be finishing when main is pushed, so its gate job decides."""
    query = urllib.parse.urlencode({'event': 'merge_group', 'head_sha': sha, 'per_page': 20})
    for run in api('GET', f'repos/{{repo}}/actions/workflows/ci.yml/runs?{query}').get('workflow_runs', []):
        jobs = api('GET', f'repos/{{repo}}/actions/runs/{run["id"]}/jobs?filter=latest&per_page=100').get('jobs', [])
        if built_in_queue(jobs):
            return True
    return False


def superseded_runs(runs, number, own_sha, current_run):
    """The older runs of this pull request's dead merge groups. The queue
    rebuilds an entry on a new base when one ahead of it leaves, under a new
    ref, and GitHub doesn't cancel the old group's run, which keeps holding
    runners the new one needs."""
    dead = []
    for run in runs:
        match = QUEUE_REF.search(run.get('head_branch') or '')
        if (match and int(match.group(1)) == number and run.get('head_sha') != own_sha
                and int(run['id']) < int(current_run)):
            dead.append(int(run['id']))
    return sorted(dead)


def cancel_superseded(api, number, own_sha, current_run):
    for status in ('in_progress', 'queued'):
        query = urllib.parse.urlencode({'event': 'merge_group', 'status': status, 'per_page': 100})
        runs = api('GET', f'repos/{{repo}}/actions/workflows/ci.yml/runs?{query}').get('workflow_runs', [])
        for run in superseded_runs(runs, number, own_sha, current_run):
            print(f'Cancelling run {run}, which built a dead merge group of #{number}.')
            try:
                api('POST', f'repos/{{repo}}/actions/runs/{run}/cancel')
            except SystemExit as error:
                # Most often the run finished between the listing and now.
                print(f'::warning::Could not cancel run {run}: {error}')


def run_cancel(arguments):
    """Cancel this queue entry's dead merge groups' runs. A failure costs
    runner time, never a verdict, so it only warns."""
    repository = os.environ['GITHUB_REPOSITORY']
    api = github(repository, os.environ['GITHUB_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'),
                 deadline=time.monotonic() + PLAN_BUDGET_SECONDS)
    try:
        cancel_superseded(api, queue_pull_number(os.environ['MERGE_GROUP_HEAD_REF']), os.environ['GITHUB_SHA'],
                          os.environ.get('GITHUB_RUN_ID', '0'))
    except (SystemExit, ValueError) as error:
        print(f'::warning::Could not cancel the runs of dead merge groups: {error}')
    return 0


def run_plan(arguments):
    event = os.environ['GITHUB_EVENT_NAME']
    freeze = bool(os.environ.get('MERGE_FREEZE', '').strip())
    queue_top = None
    passed = False
    docs_only = False
    if event in ('merge_group', 'push'):
        repository = os.environ['GITHUB_REPOSITORY']
        # The plan job has five minutes; its lookups get three, so a slow API
        # still leaves time to fall back and write the outputs.
        deadline = time.monotonic() + PLAN_BUDGET_SECONDS
        api = github(repository, os.environ['GITHUB_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'),
                     deadline=deadline)
        # A lookup that fails after its retries costs this run its shortcut,
        # never its verdict: the entry builds for itself, the push runs
        # every tier.
        if event == 'merge_group' and not freeze:
            branch = os.environ['MERGE_GROUP_BASE_REF'].removeprefix('refs/heads/')
            try:
                number = queue_pull_number(os.environ['MERGE_GROUP_HEAD_REF'])
                queue_top = stack_top(queue_entries(api, repository, branch, deadline), number, branch)
            except (SystemExit, ValueError) as error:
                print(f'::warning::Could not read the merge queue, so this entry builds for itself: {error}')
            if queue_top is None:
                base_sha = os.environ.get('MERGE_GROUP_BASE_SHA', '')
                try:
                    docs_only = compare_docs_only(api, base_sha, os.environ['GITHUB_SHA'])
                except SystemExit as error:
                    print(f'::warning::Could not classify the merge group diff, so every tier runs: {error}')
        if event == 'push':
            before = os.environ.get('PUSH_BEFORE_SHA', '')
            sha = os.environ['GITHUB_SHA']
            branch = os.environ.get('GITHUB_REF_NAME', 'main')
            try:
                docs_only = compare_docs_only(api, before, sha) and passed_on_main(api, before, branch)
            except SystemExit as error:
                print(f'::warning::Could not classify the push diff, so every tier runs: {error}')
            if not docs_only:
                try:
                    passed = passed_in_queue(api, sha)
                except SystemExit as error:
                    print(f'::warning::Could not tell whether the merge queue passed this commit, so every tier runs: {error}')
    mode = mode_for(event, freeze, queue_top, passed, docs_only)
    packages = []
    if mode == 'pr':
        mode, packages = pull_request_plan(os.environ.get('PR_BASE_SHA', ''))
    print(f'mode: {mode}, packages: {packages or "all applicable"}')
    if queue_top is not None:
        print(f'#{queue_top["pullRequest"]["number"]}, higher in this stack, is being built behind this entry; '
              f'this entry passes or fails with that build ({queue_top["headCommit"]["oid"]}).')
    if arguments.github_output:
        with open(arguments.github_output, 'a') as output:
            output.write(f'mode={mode}\n')
            output.write('jobs=' + json.dumps(sorted(EXPECTED[mode])) + '\n')
            if packages:
                output.write('packages=' + ' '.join(packages) + '\n')
            for name, value in switches(mode).items():
                output.write(f'{name}={"true" if value else "false"}\n')
    return 0


def pull_merged(api, repository, number, deadline=None):
    pull = graphql(api, repository, PULL_QUERY, deadline=deadline, number=number).get('repository', {}).get('pullRequest') or {}
    return bool(pull.get('merged'))


def members_above(entries, number, base_branch):
    """The entries of `number`'s stack queued behind it, lowest first, in any
    state."""
    def own(entry):
        pull = entry.get('pullRequest') or {}
        return bool(pull) and not pull.get('isCrossRepository') and pull.get('headRefName') != base_branch

    current = next((entry for entry in entries if (entry.get('pullRequest') or {}).get('number') == number), None)
    if current is None or not own(current):
        return []
    chain, above = {number}, []
    while True:
        later = [
            entry for entry in entries
            if own(entry)
            and entry['pullRequest']['baseRefName'] == current['pullRequest']['headRefName']
            and entry['position'] > current['position']
            and entry['pullRequest']['number'] not in chain
        ]
        if not later:
            return above
        current = min(later, key=lambda entry: entry['position'])
        chain.add(current['pullRequest']['number'])
        above.append(current)


def standing(entries, number, own_sha, branch):
    """Where this queue entry stands: ('gone', None) when it left the queue;
    ('fail', reason) when the queue rebuilt it or no member above it can still
    land; ('wait', reason) while the member above it waits for its new build;
    else ('follow', the entry whose build vouches for it)."""
    own = next((entry for entry in entries if (entry.get('pullRequest') or {}).get('number') == number), None)
    if own is None:
        return 'gone', None
    if (own.get('headCommit') or {}).get('oid') != own_sha:
        return 'fail', f'The queue rebuilt #{number}; its new run gives the verdict.'
    followed = stack_top(entries, number, branch)
    if followed is not None:
        return 'follow', followed
    if any(entry.get('state') != 'UNMERGEABLE' for entry in members_above(entries, number, branch)):
        return 'wait', f'The member above #{number} is waiting for its new build.'
    return 'fail', f'No member above #{number} can still land, so nothing vouches for it.'


def run_follow(arguments, clock=time.monotonic, pause=time.sleep):
    """Wait for the build that vouches for this queue entry. Each poll reads
    the queue again: an entry the queue rebuilt or dropped has a new run or no
    future, and a followed build the queue rebuilt is followed anew. A passing
    gate counts only if, read after it, the queue still holds that build. A
    poll that fails is polled again, until the deadline."""
    repository = os.environ['GITHUB_REPOSITORY']
    own_sha = os.environ['GITHUB_SHA']
    number = queue_pull_number(os.environ['MERGE_GROUP_HEAD_REF'])
    deadline = clock() + arguments.deadline_minutes * 60
    # Every call, its retries included, ends by the deadline, so the gate
    # still reports inside its job's timeout.
    api = github(repository, os.environ['GITHUB_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'),
                 deadline=deadline, clock=clock)
    query = urllib.parse.urlencode({'check_name': GATE, 'filter': 'latest', 'per_page': 100})

    def where():
        state, detail = standing(queue_entries(api, repository, arguments.branch, deadline), number, own_sha, arguments.branch)
        if state == 'gone':
            if pull_merged(api, repository, number, deadline):
                return 'pass', f'#{number} merged with the build it followed.'
            return 'fail', f'#{number} left the merge queue without merging.'
        return state, detail

    def verdict_of(followed):
        sha = followed['headCommit']['oid']
        gate = latest_gate(api('GET', f'repos/{{repo}}/commits/{sha}/check-runs?{query}').get('check_runs', []))
        if not gate or gate.get('status') != 'completed':
            return None
        print(f'{GATE} of #{followed["pullRequest"]["number"]} on {sha}: {gate.get("conclusion")} ({gate.get("html_url")})')
        return gate.get('conclusion')

    while True:
        try:
            state, detail = where()
            if state in ('pass', 'fail'):
                print(detail)
                return 0 if state == 'pass' else 1
            if state == 'follow':
                conclusion = verdict_of(detail)
                if conclusion is not None:
                    # A verdict counts only for a build the queue still holds
                    # once it is read: a rebuild cancels the old group's run,
                    # and a dequeued build vouches for nothing.
                    again, after = where()
                    same = again == 'follow' and after['headCommit']['oid'] == detail['headCommit']['oid']
                    if again == 'pass' or (same and conclusion == 'success'):
                        return 0
                    if again == 'fail' or same:
                        print(after if again == 'fail' else f'The build #{number} follows ended {conclusion}.')
                        return 1
                    print(f'The queue changed what vouches for #{number} while its verdict was read; waiting again.')
            else:
                print(detail)
        except SystemExit as error:
            print(f'::warning::A poll failed and will be retried: {error}')
        if clock() >= deadline:
            print(f'The build #{number} follows did not finish within {arguments.deadline_minutes} minutes.')
            return 1
        pause(arguments.interval + random.uniform(0, arguments.interval / 4))


def run_verdict(arguments):
    needs = json.loads(os.environ['NEEDS'])
    unstarted = frozenset()
    if excusable(needs):
        api = github(os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_TOKEN'],
                     os.environ.get('GITHUB_API_URL', 'https://api.github.com'),
                     deadline=time.monotonic() + PLAN_BUDGET_SECONDS)
        try:
            unstarted = unstarted_jobs(needs, api, os.environ['GITHUB_RUN_ID'])
        except SystemExit as error:
            print(f'::warning::Could not read this run\'s jobs, so no retry excuses its first attempt: {error}')
    problems = verdict(arguments.mode, needs, unstarted)
    # A following member's gate waits itself, so the queue is read for the
    # last time right before its verdict is reported. A verdict that already
    # fails needs no wait.
    if arguments.mode == 'follow' and not problems and run_follow(arguments) != 0:
        problems.append('the build this stack member follows did not pass while the queue still held it')
    for problem in problems:
        print(f'::error::{problem}')
    if not problems:
        print(f'Every job the {arguments.mode} mode needs passed.')
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)

    planning = commands.add_parser('plan')
    planning.add_argument('--github-output')
    planning.set_defaults(run=run_plan)

    cancelling = commands.add_parser('cancel')
    cancelling.set_defaults(run=run_cancel)

    following = commands.add_parser('follow')
    following.add_argument('--branch', default='main')
    following.add_argument('--interval', type=float, default=120)
    following.add_argument('--deadline-minutes', type=float, required=True)
    following.set_defaults(run=run_follow)

    judging = commands.add_parser('verdict')
    judging.add_argument('--mode', required=True)
    judging.add_argument('--branch', default='main')
    judging.add_argument('--interval', type=float, default=120)
    judging.add_argument('--deadline-minutes', type=float, default=160)
    judging.set_defaults(run=run_verdict)

    arguments = parser.parse_args()
    return arguments.run(arguments)


if __name__ == '__main__':
    sys.exit(main())
