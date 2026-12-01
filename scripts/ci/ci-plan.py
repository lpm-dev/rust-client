#!/usr/bin/env python3
"""Decide what a CI run tests, wait on a stack's top in the merge queue, and
give the one verdict branch protection requires.

  plan     picks the run's mode from its event and writes the job switches
  follow   waits for the CI gate of the stack's top in the merge queue
  verdict  passes only when every job the mode needs succeeded and none failed

Modes:
  pr      a pull request: the pull request tier
  queue   a merge queue entry: the pull request tier and the platform tier
  follow  a stack member with a higher member being built behind it: the
          queue builds every entry, and the higher build holds this one's
          commits, so this entry waits for its verdict instead of building
  mirror  a push to main of a commit the merge queue built and passed: only
          the post-merge jobs
  full    any other run on main: every tier
  frozen  a merge queue entry while MERGE_FREEZE is set: fails
"""
import argparse
import json
import os
import random
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

GATE = 'CI gate'
# The follow job's name. A queue run in which it ran only waited for another
# build, so it is no evidence that its own commit was tested.
FOLLOW_JOB = "Wait for the stack's top in the merge queue"
# Pushes that change any lockfile or the toolchain pin, which the cache keys
# hash, get every tier, so main's caches for them are saved at once instead
# of by the next daily run.
def is_cache_input(filename):
    return filename == 'rust-toolchain.toml' or filename == 'Cargo.lock' or filename.endswith('/Cargo.lock')

TIER = frozenset({
    'release-check', 'lint', 'musl', 'experimental-http3', 'workspace-tests',
    'special-tests', 'macos-build-checks', 'wiping-allocator-miri',
    'engine-compatibility', 'windows-platform-backends', 'windows-clippy',
})
PLATFORM = frozenset({'windows-filesystem', 'macos-workspace-tests'})
POST_MERGE = frozenset({'audit-fixtures'})
FOLLOW = frozenset({'follow'})

EXPECTED = {
    'pr': TIER,
    'queue': TIER | PLATFORM,
    'follow': FOLLOW,
    'mirror': POST_MERGE,
    'full': TIER | PLATFORM | POST_MERGE,
    'frozen': frozenset(),
}

# Entries the queue is building, or has locked to merge once their build
# passed. A member follows only one of these: a member still waiting for a
# build slot would not report before the follower's own wait ran out.
BUILDING = frozenset({'AWAITING_CHECKS', 'MERGEABLE', 'LOCKED'})

QUEUE_REF = re.compile(r'(?:^|/)gh-readonly-queue/[^/]+/pr-(\d+)-[0-9a-f]{40}$')

TRANSIENT_STATUSES = frozenset({500, 502, 503, 504})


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


def mode_for(event, freeze=False, queue_top=None, passed_in_queue=False, cache_inputs_changed=False):
    """The run's mode, from facts the caller looked up."""
    if event == 'pull_request':
        return 'pr'
    if event == 'merge_group':
        if freeze:
            return 'frozen'
        return 'follow' if queue_top is not None else 'queue'
    if event == 'push' and passed_in_queue and not cache_inputs_changed:
        return 'mirror'
    return 'full'


def switches(mode):
    """Which job groups run in `mode`."""
    expected = EXPECTED[mode]
    return {
        'tier': bool(expected & TIER),
        'platform': bool(expected & PLATFORM),
        'post_merge': bool(expected & POST_MERGE),
        'follow': bool(expected & FOLLOW),
    }


def verdict(mode, needs, event='', freeze=False):
    """The reasons the gate fails; empty when it passes."""
    problems = []
    plan = (needs.get('plan') or {}).get('result')
    if plan != 'success':
        problems.append(f'plan: {plan}')
    expected = EXPECTED.get(mode)
    if expected is None:
        problems.append(f'unknown mode {mode!r}')
        expected = frozenset()
    if mode == 'frozen' or (event == 'merge_group' and freeze):
        problems.append('MERGE_FREEZE is set, so the merge queue lands nothing until it is cleared')
    for job in sorted(expected - needs.keys()):
        problems.append(f'{job}: not among the gate\'s needs')
    for job in sorted(needs):
        if job == 'plan':
            continue
        result = (needs[job] or {}).get('result')
        if job in expected and result != 'success':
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


def built_in_queue(jobs):
    """Whether a successful queue run's jobs show it built its own commit:
    its gate passed and it did not merely wait for another entry's build."""
    by_name = {job.get('name'): job.get('conclusion') for job in jobs}
    return by_name.get(GATE) == 'success' and by_name.get(FOLLOW_JOB) in ('skipped', None)


def changes_cache_inputs(compare):
    """Whether a push's comparison touches the lockfile or the toolchain pin.
    A comparison GitHub truncated may hide them, so it counts as touching."""
    files = compare.get('files')
    if files is None or len(files) >= 300:
        return True
    return any(is_cache_input(file.get('filename', '')) for file in files)


class Transient(Exception):
    pass


def github(repository, token, base, attempts=6, pause=time.sleep):
    def api(method, path, body=None):
        url = f'{base}/{path.lstrip("/")}'.replace('{repo}', repository)
        for attempt in range(attempts):
            request = urllib.request.Request(
                url, method=method,
                data=None if body is None else json.dumps(body).encode(),
                headers={
                    'Accept': 'application/vnd.github+json',
                    'Authorization': f'Bearer {token}',
                    'X-GitHub-Api-Version': '2022-11-28',
                })
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    return json.load(response)
            except urllib.error.HTTPError as error:
                detail = error.read().decode(errors='replace')
                limited = error.code == 429 or (error.code == 403 and (
                    error.headers.get('X-RateLimit-Remaining') == '0' or 'rate limit' in detail.lower()))
                transient = limited or error.code in TRANSIENT_STATUSES
                if not transient or attempt == attempts - 1:
                    raise SystemExit(f'{method} {path} failed: {error.code} {detail}')
                wait = float(error.headers.get('Retry-After') or 0) or 2 ** attempt * 5
            except (urllib.error.URLError, socket.timeout, ConnectionError) as error:
                if attempt == attempts - 1:
                    raise SystemExit(f'{method} {path} failed: {error}')
                wait = 2 ** attempt * 5
            print(f'{method} {path}: retrying in {wait:.0f}s', file=sys.stderr)
            pause(wait)
        raise AssertionError('unreachable')
    return api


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


def graphql(api, repository, query, **variables):
    owner, name = repository.split('/')
    data = api('POST', 'graphql', {'query': query, 'variables': {'owner': owner, 'name': name, **variables}})
    if data.get('errors'):
        raise SystemExit(f'GraphQL query failed: {data["errors"]}')
    return data.get('data') or {}


def queue_entries(api, repository, branch):
    queue = graphql(api, repository, QUEUE_QUERY, branch=branch).get('repository', {}).get('mergeQueue') or {}
    return (queue.get('entries') or {}).get('nodes') or []


def passed_in_queue(api, sha):
    """Whether a merge queue run built this commit itself and passed. The run
    may still be finishing when main is pushed, so its gate job decides."""
    query = urllib.parse.urlencode({'event': 'merge_group', 'head_sha': sha, 'per_page': 20})
    for run in api('GET', f'repos/{{repo}}/actions/workflows/ci.yml/runs?{query}').get('workflow_runs', []):
        jobs = api('GET', f'repos/{{repo}}/actions/runs/{run["id"]}/jobs?filter=latest&per_page=100').get('jobs', [])
        if built_in_queue(jobs):
            return True
    return False


def run_plan(arguments):
    event = os.environ['GITHUB_EVENT_NAME']
    freeze = bool(os.environ.get('MERGE_FREEZE', '').strip())
    queue_top = None
    passed = False
    changed = False
    if event in ('merge_group', 'push'):
        repository = os.environ['GITHUB_REPOSITORY']
        api = github(repository, os.environ['GITHUB_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'))
        # A lookup that fails after its retries costs this run its shortcut,
        # never its verdict: the entry builds for itself, the push runs
        # every tier.
        if event == 'merge_group' and not freeze:
            number = queue_pull_number(os.environ['MERGE_GROUP_HEAD_REF'])
            branch = os.environ['MERGE_GROUP_BASE_REF'].removeprefix('refs/heads/')
            try:
                queue_top = stack_top(queue_entries(api, repository, branch), number, branch)
            except SystemExit as error:
                print(f'::warning::Could not read the merge queue, so this entry builds for itself: {error}')
        if event == 'push':
            sha = os.environ['GITHUB_SHA']
            before = os.environ.get('PUSH_BEFORE', '')
            try:
                passed = passed_in_queue(api, sha)
                if passed:
                    changed = not re.fullmatch(r'[0-9a-f]{40}', before) or set(before) == {'0'} or changes_cache_inputs(
                        api('GET', f'repos/{{repo}}/compare/{before}...{sha}'))
            except SystemExit as error:
                print(f'::warning::Could not tell whether the merge queue passed this commit, so every tier runs: {error}')
                passed = False
    mode = mode_for(event, freeze, queue_top, passed, changed)
    print(f'mode: {mode}')
    if queue_top is not None:
        print(f'#{queue_top["pullRequest"]["number"]}, higher in this stack, is being built behind this entry; '
              f'this entry passes or fails with that build ({queue_top["headCommit"]["oid"]}).')
    if passed and changed:
        print('The merge queue passed this commit, but it changes the lockfile or the toolchain, so every tier runs '
              'and saves main\'s caches.')
    if arguments.github_output:
        with open(arguments.github_output, 'a') as output:
            output.write(f'mode={mode}\n')
            for name, value in switches(mode).items():
                output.write(f'{name}={"true" if value else "false"}\n')
    return 0


def pull_merged(api, repository, number):
    pull = graphql(api, repository, PULL_QUERY, number=number).get('repository', {}).get('pullRequest') or {}
    return bool(pull.get('merged'))


def standing(entries, number, own_sha, branch):
    """Where this queue entry stands: ('gone', None) when it left the queue,
    ('fail', reason) when the queue rebuilt it or nothing above it is being
    built, else ('follow', the entry whose build vouches for it)."""
    own = next((entry for entry in entries if (entry.get('pullRequest') or {}).get('number') == number), None)
    if own is None:
        return 'gone', None
    if (own.get('headCommit') or {}).get('oid') != own_sha:
        return 'fail', f'The queue rebuilt #{number}; its new run gives the verdict.'
    followed = stack_top(entries, number, branch)
    if followed is None:
        return 'fail', f'No member above #{number} is being built any more, so nothing vouches for it.'
    return 'follow', followed


def run_follow(arguments, clock=time.monotonic, pause=time.sleep):
    """Wait for the build that vouches for this queue entry. Each poll reads
    the queue again: an entry the queue rebuilt or dropped has a new run or no
    future, and a followed build the queue rebuilt is followed anew. A passing
    gate counts only if, read after it, the queue still holds that build."""
    repository = os.environ['GITHUB_REPOSITORY']
    own_sha = os.environ['GITHUB_SHA']
    number = queue_pull_number(os.environ['MERGE_GROUP_HEAD_REF'])
    api = github(repository, os.environ['GITHUB_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'))
    deadline = clock() + arguments.deadline_minutes * 60
    query = urllib.parse.urlencode({'check_name': GATE, 'filter': 'latest', 'per_page': 100})

    def where():
        state, detail = standing(queue_entries(api, repository, arguments.branch), number, own_sha, arguments.branch)
        if state == 'gone':
            if pull_merged(api, repository, number):
                return 'pass', f'#{number} merged with the build it followed.'
            return 'fail', f'#{number} left the merge queue without merging.'
        return state, detail

    state, detail = where()
    while True:
        if state != 'follow':
            print(detail)
            return 0 if state == 'pass' else 1
        sha = detail['headCommit']['oid']
        gate = latest_gate(api('GET', f'repos/{{repo}}/commits/{sha}/check-runs?{query}').get('check_runs', []))
        if gate and gate.get('status') == 'completed':
            print(f'{GATE} of #{detail["pullRequest"]["number"]} on {sha}: {gate.get("conclusion")} ({gate.get("html_url")})')
            if gate.get('conclusion') != 'success':
                return 1
            state, after = where()
            if state == 'follow' and after['headCommit']['oid'] == sha:
                return 0
            if state == 'follow':
                print(f'The queue rebuilt the build #{number} follows while its verdict was read; following the new one.')
            detail = after
            continue
        if clock() >= deadline:
            print(f'The build #{number} follows did not finish within {arguments.deadline_minutes} minutes.')
            return 1
        pause(arguments.interval + random.uniform(0, arguments.interval / 4))
        state, detail = where()


def run_verdict(arguments):
    freeze = bool(os.environ.get('MERGE_FREEZE', '').strip())
    problems = verdict(arguments.mode, json.loads(os.environ['NEEDS']), os.environ.get('GITHUB_EVENT_NAME', ''), freeze)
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

    following = commands.add_parser('follow')
    following.add_argument('--branch', default='main')
    following.add_argument('--interval', type=float, default=120)
    following.add_argument('--deadline-minutes', type=float, required=True)
    following.set_defaults(run=run_follow)

    judging = commands.add_parser('verdict')
    judging.add_argument('--mode', required=True)
    judging.set_defaults(run=run_verdict)

    arguments = parser.parse_args()
    return arguments.run(arguments)


if __name__ == '__main__':
    sys.exit(main())
