import contextlib
import importlib.util
import io
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/ci'))
spec = importlib.util.spec_from_file_location('ci_plan', ROOT / 'scripts/ci/ci-plan.py')
ci_plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_plan)

SHA = 'a' * 40
TOP_SHA = 'b' * 40


def entry(position, number, head, base, sha=None, state='AWAITING_CHECKS', fork=False):
    return {
        'position': position,
        'state': state,
        'headCommit': {'oid': sha or f'{number:040d}'},
        'pullRequest': {'number': number, 'headRefName': head, 'baseRefName': base, 'isCrossRepository': fork},
    }


def passed(*jobs):
    return {job: {'result': 'success'} for job in ('plan', *jobs)}


def everything_else_skipped(needs):
    jobs = ci_plan.TIER | ci_plan.PLATFORM | ci_plan.POST_MERGE | set(ci_plan.RETRIED_BY.values())
    return {**{job: {'result': 'skipped'} for job in jobs}, **needs}


def quietly(function, *arguments, **keywords):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*arguments, **keywords)


class InventoryTests(unittest.TestCase):
    """The jobs each mode needs, written out independently of the planner, so a
    job dropped from both the planner and the workflow still fails a test."""

    def test_each_mode_needs_exactly_these_jobs(self):
        tier = {'release-check', 'lint', 'musl', 'experimental-http3', 'workspace-tests', 'special-tests',
                'macos-build-checks', 'wiping-allocator-miri', 'engine-compatibility',
                'windows-platform-backends', 'windows-clippy'}
        platform = {'windows-filesystem', 'macos-workspace-tests'}
        self.assertEqual(ci_plan.EXPECTED, {
            'pr': tier,
            'pr-cli': tier - {'wiping-allocator-miri', 'engine-compatibility'},
            'pr-leaf': {'lint', 'workspace-tests', 'wiping-allocator-miri', 'engine-compatibility',
                        'macos-build-checks', 'windows-clippy'},
            'pr-docs': set(),
            'queue': tier | platform,
            'queue-docs': set(),
            'follow': set(),
            'mirror': {'audit-fixtures'},
            'push-docs': set(),
            'full': tier | platform | {'audit-fixtures'},
            'frozen': set(),
        })

    def test_only_the_macos_jobs_get_a_second_try_at_a_runner(self):
        self.assertEqual(ci_plan.RETRIED_BY, {
            'macos-build-checks': 'macos-build-checks-retry',
            'macos-workspace-tests': 'macos-workspace-tests-retry',
        })
        self.assertEqual(ci_plan.FIRST_ATTEMPT, {
            'macos-build-checks': 'macOS clippy, release warnings, keychain and app bundle checks',
            'macos-workspace-tests': 'macos-workspace-tests / macOS workspace tests (focused)',
        })


class QueueRefTests(unittest.TestCase):
    def test_the_pull_request_number_comes_from_the_merge_group_ref(self):
        self.assertEqual(ci_plan.queue_pull_number(f'refs/heads/gh-readonly-queue/main/pr-1432-{SHA}'), 1432)
        self.assertEqual(ci_plan.queue_pull_number(f'gh-readonly-queue/main/pr-7-{SHA}'), 7)

    def test_a_ref_outside_the_merge_queue_is_refused(self):
        for ref in ('refs/heads/main', f'refs/heads/pr-7-{SHA}', 'refs/heads/gh-readonly-queue/main/pr-7-abc'):
            with self.assertRaises(ValueError):
                ci_plan.queue_pull_number(ref)


class StackTopTests(unittest.TestCase):
    STACK = [
        entry(1, 10, 'bottom', 'main'),
        entry(2, 11, 'middle', 'bottom'),
        entry(3, 12, 'top', 'middle'),
    ]

    def top(self, entries, number):
        return ci_plan.stack_top(entries, number, 'main')

    def test_a_stack_member_follows_the_top_of_its_stack(self):
        self.assertEqual(self.top(self.STACK, 10)['pullRequest']['number'], 12)
        self.assertEqual(self.top(self.STACK, 11)['pullRequest']['number'], 12)

    def test_the_top_of_a_stack_builds_for_itself(self):
        self.assertIsNone(self.top(self.STACK, 12))

    def test_an_unrelated_pull_request_behind_a_stack_is_not_its_top(self):
        self.assertIsNone(self.top([entry(1, 10, 'bottom', 'main'), entry(2, 20, 'other', 'main')], 10))

    def test_a_pull_request_queued_ahead_of_its_base_member_is_not_followed(self):
        entries = [entry(1, 11, 'middle', 'bottom'), entry(2, 10, 'bottom', 'main')]
        self.assertIsNone(self.top(entries, 10), 'the queue builds entries in order, so only later entries hold this one')

    def test_an_entry_missing_from_the_queue_builds_for_itself(self):
        self.assertIsNone(self.top(self.STACK, 99))

    def test_a_member_follows_the_highest_member_the_queue_is_building(self):
        for state in ('QUEUED', 'UNMERGEABLE', None):
            entries = self.STACK[:2] + [entry(3, 12, 'top', 'middle', state=state)]
            with self.subTest(state=state):
                self.assertEqual(self.top(entries, 10)['pullRequest']['number'], 11,
                                 'a top the queue is not building yet would not report in time')
                self.assertIsNone(self.top(entries, 11), 'the highest member being built builds for itself')

    def test_a_member_keeps_following_a_build_the_queue_has_locked_to_merge(self):
        entries = self.STACK[:2] + [entry(3, 12, 'top', 'middle', state='LOCKED')]
        self.assertEqual(self.top(entries, 10)['pullRequest']['number'], 12)

    def test_an_unrelated_entry_between_members_does_not_break_the_stack(self):
        entries = [entry(1, 10, 'bottom', 'main'), entry(2, 20, 'other', 'main'), entry(3, 11, 'top', 'bottom')]
        self.assertEqual(self.top(entries, 10)['pullRequest']['number'], 11)
        self.assertIsNone(self.top(entries, 20))

    def test_a_member_without_a_merge_group_commit_is_not_waited_for(self):
        top = entry(3, 12, 'top', 'middle')
        top['headCommit'] = None
        self.assertEqual(self.top(self.STACK[:2] + [top], 10)['pullRequest']['number'], 11)
        middle = entry(2, 11, 'middle', 'bottom')
        middle['headCommit'] = None
        self.assertIsNone(self.top([self.STACK[0], middle, top], 10))

    def test_a_fork_entry_never_forms_a_stack(self):
        fork_main = [entry(1, 10, 'main', 'main', fork=True), entry(2, 11, 'feature', 'main')]
        self.assertIsNone(self.top(fork_main, 10), "a fork's branch named main is not this repository's main")
        fork_above = [entry(1, 10, 'bottom', 'main'), entry(2, 11, 'bottom-next', 'bottom', fork=True)]
        self.assertIsNone(self.top(fork_above, 10), "a fork's pull request based on our branch name is not our stack")

    def test_a_cycle_of_bases_ends(self):
        entries = [entry(1, 10, 'a', 'b'), entry(2, 11, 'b', 'a')]
        self.assertEqual(self.top(entries, 10)['pullRequest']['number'], 11)


class ModeTests(unittest.TestCase):
    def test_each_event_gets_its_mode(self):
        top = entry(3, 12, 'top', 'middle')
        self.assertEqual(ci_plan.mode_for('pull_request'), 'pr')
        self.assertEqual(ci_plan.mode_for('merge_group'), 'queue')
        self.assertEqual(ci_plan.mode_for('merge_group', docs_only=True), 'queue-docs')
        self.assertEqual(ci_plan.mode_for('merge_group', queue_top=top), 'follow')
        self.assertEqual(ci_plan.mode_for('merge_group', queue_top=top, docs_only=True), 'follow')
        self.assertEqual(ci_plan.mode_for('merge_group', freeze=True, queue_top=top), 'frozen')
        self.assertEqual(ci_plan.mode_for('merge_group', freeze=True, docs_only=True), 'frozen')
        self.assertEqual(ci_plan.mode_for('push', docs_only=True), 'push-docs')
        self.assertEqual(ci_plan.mode_for('push', passed_in_queue=True), 'mirror')
        self.assertEqual(ci_plan.mode_for('push'), 'full')
        self.assertEqual(ci_plan.mode_for('schedule', docs_only=True), 'full')
        self.assertEqual(ci_plan.mode_for('workflow_dispatch', docs_only=True), 'full')

    def test_a_freeze_holds_only_the_merge_queue(self):
        self.assertEqual(ci_plan.mode_for('pull_request', freeze=True), 'pr')
        self.assertEqual(ci_plan.mode_for('push', freeze=True), 'full')

    def test_switches_follow_the_mode(self):
        self.assertEqual(ci_plan.switches('pr'), {'tier': True, 'platform': False, 'post_merge': False})
        self.assertEqual(ci_plan.switches('pr-docs'), {'tier': False, 'platform': False, 'post_merge': False})
        self.assertEqual(ci_plan.switches('queue'), {'tier': True, 'platform': True, 'post_merge': False})
        self.assertEqual(ci_plan.switches('queue-docs'), {'tier': False, 'platform': False, 'post_merge': False})
        self.assertEqual(ci_plan.switches('follow'), {'tier': False, 'platform': False, 'post_merge': False})
        self.assertEqual(ci_plan.switches('mirror'), {'tier': False, 'platform': False, 'post_merge': True})
        self.assertEqual(ci_plan.switches('push-docs'), {'tier': False, 'platform': False, 'post_merge': False})
        self.assertEqual(ci_plan.switches('full'), {'tier': True, 'platform': True, 'post_merge': True})
        self.assertEqual(ci_plan.switches('frozen'), {'tier': False, 'platform': False, 'post_merge': False})


class VerdictTests(unittest.TestCase):
    def test_each_mode_passes_when_its_jobs_pass_and_the_rest_skip(self):
        for mode, jobs in ci_plan.EXPECTED.items():
            if mode == 'frozen':
                continue
            with self.subTest(mode=mode):
                self.assertEqual(ci_plan.verdict(mode, everything_else_skipped(passed(*jobs))), [])

    def test_a_job_the_mode_needs_must_succeed(self):
        for mode, jobs in ci_plan.EXPECTED.items():
            for job in jobs:
                for result in ('failure', 'cancelled', 'skipped'):
                    with self.subTest(mode=mode, job=job, result=result):
                        needs = everything_else_skipped(passed(*jobs))
                        needs[job] = {'result': result}
                        self.assertIn(f'{job}: {result}', ci_plan.verdict(mode, needs))

    def test_a_job_outside_the_mode_may_not_fail(self):
        needs = everything_else_skipped(passed(*ci_plan.TIER))
        needs['audit-fixtures'] = {'result': 'failure'}
        self.assertIn('audit-fixtures: failure', ci_plan.verdict('pr', needs))

    def test_the_gate_fails_when_the_plan_did_not_succeed(self):
        for result in ('failure', 'cancelled', 'skipped'):
            needs = everything_else_skipped(passed(*ci_plan.TIER))
            needs['plan'] = {'result': result}
            self.assertIn(f'plan: {result}', ci_plan.verdict('pr', needs))

    def test_a_missing_or_unknown_mode_fails(self):
        self.assertIn("unknown mode ''", ci_plan.verdict('', everything_else_skipped(passed())))

    def test_a_job_the_mode_needs_must_be_among_the_gates_needs(self):
        self.assertIn("lint: not among the gate's needs", ci_plan.verdict('pr', passed(*sorted(ci_plan.TIER - {'lint'}))))

    def test_a_frozen_queue_entry_fails(self):
        problems = ci_plan.verdict('frozen', everything_else_skipped(passed()))
        self.assertTrue(any('MERGE_FREEZE' in problem for problem in problems))

    def retried(self, mode, job, first, retry, unstarted=None):
        needs = everything_else_skipped(passed(*ci_plan.EXPECTED[mode]))
        needs[job] = first
        needs[ci_plan.RETRIED_BY[job]] = retry
        return ci_plan.verdict(mode, needs, frozenset({job} if unstarted is None else unstarted))

    def test_a_job_that_never_got_a_runner_passes_on_its_retry(self):
        for mode in ('pr', 'queue', 'full'):
            for job in sorted(ci_plan.RETRIED_BY.keys() & ci_plan.EXPECTED[mode]):
                # GitHub reports a job it found no runner for as abandoned.
                with self.subTest(mode=mode, job=job):
                    self.assertEqual(self.retried(mode, job, {'result': 'abandoned'}, {'result': 'success'}), [])

    def test_a_retry_never_excuses_a_job_that_ran(self):
        for job in ci_plan.RETRIED_BY:
            # A runner lost after taking its job reports it abandoned too, but
            # the jobs API shows that runner; a timed-out job is cancelled.
            for first, unstarted in (({'result': 'abandoned'}, set()),
                                     ({'result': 'cancelled'}, {job}),
                                     ({'result': 'failure'}, {job}),
                                     ({'result': 'skipped'}, {job})):
                with self.subTest(job=job, first=first, unstarted=unstarted):
                    problems = self.retried('queue', job, first, {'result': 'success'}, unstarted)
                    self.assertIn(f"{job}: {first['result']}", problems)

    def test_a_retry_that_fails_or_finds_no_runner_fails_the_gate(self):
        for job, retry in ci_plan.RETRIED_BY.items():
            for result in ('failure', 'abandoned', 'cancelled', 'skipped'):
                with self.subTest(job=job, retry=result):
                    problems = self.retried('queue', job, {'result': 'abandoned'}, {'result': result})
                    self.assertIn(f'{job}: abandoned', problems)
                    if result != 'skipped':
                        self.assertIn(f'{retry}: {result}', problems)

    def test_only_a_job_that_has_a_retry_is_excused_for_finding_no_runner(self):
        needs = everything_else_skipped(passed(*ci_plan.EXPECTED['queue']))
        needs['windows-filesystem'] = {'result': 'abandoned'}
        self.assertIn('windows-filesystem: abandoned', ci_plan.verdict('queue', needs, frozenset({'windows-filesystem'})))


def api_job(name, runner_id=0, steps=(), conclusion='cancelled'):
    return {'name': name, 'conclusion': conclusion, 'runner_id': runner_id, 'steps': list(steps)}


class UnstartedTests(unittest.TestCase):
    """The gate excuses a first attempt only when the jobs API shows GitHub
    never gave it a runner: a runner lost mid-job leaves the job abandoned and
    its outputs unset too, but the API still names that runner."""

    def needs(self, job='macos-build-checks', retry='success'):
        needs = everything_else_skipped(passed(*ci_plan.EXPECTED['queue']))
        needs[job] = {'result': 'abandoned'}
        needs[ci_plan.RETRIED_BY[job]] = {'result': retry}
        return needs

    def api(self, jobs):
        calls = []

        def api(method, path, body=None):
            calls.append(path)
            return {'jobs': jobs}
        return api, calls

    def test_the_jobs_api_confirms_which_first_attempts_never_got_a_runner(self):
        for job, name in ci_plan.FIRST_ATTEMPT.items():
            with self.subTest(job=job):
                api, calls = self.api([api_job(name), api_job('Lint', 7, [{'name': 'x'}], 'success')])
                self.assertEqual(ci_plan.unstarted_jobs(self.needs(job), api, '42'), frozenset({job}))
                self.assertEqual(calls, ['repos/{repo}/actions/runs/42/jobs?filter=latest&per_page=100&page=1'])

    def test_a_first_attempt_a_runner_took_is_never_unstarted(self):
        name = ci_plan.FIRST_ATTEMPT['macos-build-checks']
        for jobs in ([api_job(name, runner_id=1000062326)],
                     [api_job(name, steps=[{'name': 'Set up job'}])],
                     [api_job(name, conclusion='failure')],
                     [api_job(name), api_job(name)],
                     # A record missing the runner or steps proves nothing.
                     [{'name': name, 'conclusion': 'cancelled'}],
                     [{'name': name, 'conclusion': 'cancelled', 'runner_id': None, 'steps': []}],
                     [{'name': name, 'conclusion': 'cancelled', 'runner_id': 0}],
                     []):
            with self.subTest(jobs=jobs):
                api, _ = self.api(jobs)
                self.assertEqual(ci_plan.unstarted_jobs(self.needs(), api, '42'), frozenset())

    def test_the_api_is_asked_only_when_a_retry_could_excuse_a_job(self):
        def refuse(*arguments):
            raise AssertionError('no API call expected')
        for needs in (everything_else_skipped(passed(*ci_plan.EXPECTED['queue'])), self.needs(retry='failure')):
            with self.subTest(needs=needs):
                self.assertEqual(ci_plan.unstarted_jobs(needs, refuse, '42'), frozenset())

    def verdict(self, api):
        arguments = ci_plan.argparse.Namespace(mode='queue', branch='main', deadline_minutes=1, interval=0)
        env = {'NEEDS': ci_plan.json.dumps(self.needs()), 'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't',
               'GITHUB_RUN_ID': '42'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'github', return_value=api):
            return quietly(ci_plan.run_verdict, arguments)

    def test_the_gate_passes_when_the_api_confirms_the_first_attempt_never_ran(self):
        api, _ = self.api([api_job(ci_plan.FIRST_ATTEMPT['macos-build-checks'])])
        self.assertEqual(self.verdict(api), 0)

    def test_the_gate_fails_when_the_jobs_api_cannot_be_read(self):
        def broken(*arguments):
            raise SystemExit('GitHub API failed')
        self.assertEqual(self.verdict(broken), 1)



class FollowVerdictTests(unittest.TestCase):
    def verdict(self, follow_status):
        needs = everything_else_skipped(passed())
        arguments = ci_plan.argparse.Namespace(mode='follow', branch='main', deadline_minutes=1, interval=0)
        env = {'NEEDS': ci_plan.json.dumps(needs), 'GITHUB_EVENT_NAME': 'merge_group'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'run_follow', return_value=follow_status) as follow:
            status = quietly(ci_plan.run_verdict, arguments)
        follow.assert_called_once()
        return status

    def test_a_following_entry_passes_only_with_the_build_it_follows(self):
        self.assertEqual(self.verdict(0), 0)
        self.assertEqual(self.verdict(1), 1)


    def test_a_follower_whose_verdict_already_fails_does_not_wait(self):
        needs = everything_else_skipped(passed())
        needs['plan'] = {'result': 'failure'}
        arguments = ci_plan.argparse.Namespace(mode='follow', branch='main', deadline_minutes=1, interval=0)
        with patch.dict(os.environ, {'NEEDS': ci_plan.json.dumps(needs)}), \
                patch.object(ci_plan, 'run_follow', side_effect=AssertionError('no wait')):
            self.assertEqual(quietly(ci_plan.run_verdict, arguments), 1)

    def test_other_modes_never_wait(self):
        arguments = ci_plan.argparse.Namespace(mode='pr', branch='', deadline_minutes=1, interval=0)
        env = {'NEEDS': ci_plan.json.dumps(everything_else_skipped(passed(*ci_plan.TIER))), 'GITHUB_EVENT_NAME': 'pull_request'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'run_follow', side_effect=AssertionError('no wait')):
            self.assertEqual(quietly(ci_plan.run_verdict, arguments), 0)


class EvidenceTests(unittest.TestCase):
    def test_only_github_actions_gate_runs_count(self):
        runs = [
            {'id': 1, 'name': 'CI gate', 'status': 'completed', 'conclusion': 'failure', 'app': {'slug': 'github-actions'}},
            {'id': 3, 'name': 'Lint', 'status': 'completed', 'conclusion': 'success', 'app': {'slug': 'github-actions'}},
            {'id': 4, 'name': 'CI gate', 'status': 'completed', 'conclusion': 'success', 'app': {'slug': 'someone-else'}},
            {'id': 2, 'name': 'CI gate', 'status': 'in_progress', 'conclusion': None, 'app': {'slug': 'github-actions'}},
        ]
        self.assertEqual(ci_plan.latest_gate(runs)['id'], 2)
        self.assertIsNone(ci_plan.latest_gate([{'id': 1, 'name': 'Lint', 'app': {'slug': 'github-actions'}}]))

    def test_a_queue_run_that_only_followed_is_no_evidence_for_its_commit(self):
        def jobs(**conclusions):
            names = {'Plan': 'success', "Cancel this entry's dead merge groups": 'success', 'Lint': 'skipped',
                     'windows-filesystem / Windows filesystem release gate': 'skipped', 'CI gate': 'success'}
            names.update(conclusions)
            return [{'name': name, 'conclusion': conclusion} for name, conclusion in names.items()]
        built = {'Lint': 'success', 'windows-filesystem / Windows filesystem release gate': 'success'}
        self.assertTrue(ci_plan.built_in_queue(jobs(**built)))
        self.assertFalse(ci_plan.built_in_queue(jobs()), 'a follower: only Plan, the cancel job and the gate ran')
        self.assertFalse(ci_plan.built_in_queue(jobs(Lint='success')), 'the platform tier must have run too')
        self.assertFalse(ci_plan.built_in_queue(jobs(**{**built, 'CI gate': 'failure'})))
        self.assertFalse(ci_plan.built_in_queue([]))


class GraphqlTests(unittest.TestCase):
    def test_transient_graphql_errors_are_retried(self):
        replies = iter([
            {'errors': [{'type': 'RATE_LIMITED', 'message': 'API rate limit exceeded'}]},
            {'errors': [{'message': 'Something went wrong while executing your query.'}]},
            {'data': {'repository': {'pullRequest': {'merged': True}}}},
        ])
        pauses = []
        api = lambda method, path, body=None: next(replies)  # noqa: E731
        data = quietly(ci_plan.graphql, api, 'o/r', ci_plan.PULL_QUERY, pause=pauses.append, number=1)
        self.assertEqual(data, {'repository': {'pullRequest': {'merged': True}}})
        self.assertEqual(len(pauses), 2)

    def test_graphql_retries_stop_at_the_deadline(self):
        api = lambda method, path, body=None: {'errors': [{'type': 'RATE_LIMITED', 'message': 'slow down'}]}  # noqa: E731
        pauses = []
        with self.assertRaises(SystemExit):
            quietly(ci_plan.graphql, api, 'o/r', ci_plan.PULL_QUERY, pause=pauses.append, deadline=39,
                    clock=lambda: 0, number=1)
        self.assertEqual(pauses, [5], 'with 30 seconds kept for the call, the 10-second retry would end past the deadline')

    def test_a_query_error_fails_at_once(self):
        api = lambda method, path, body=None: {'errors': [{'type': 'NOT_FOUND', 'message': 'Could not resolve'}]}  # noqa: E731
        with self.assertRaises(SystemExit):
            quietly(ci_plan.graphql, api, 'o/r', ci_plan.PULL_QUERY, pause=lambda seconds: None, number=1)


class SupersededRunTests(unittest.TestCase):
    def test_older_queue_runs_of_the_same_pull_request_are_cancelled(self):
        runs = [
            {'id': 1, 'head_branch': f'gh-readonly-queue/main/pr-10-{"1" * 40}', 'head_sha': 'a1' * 20},
            {'id': 2, 'head_branch': f'gh-readonly-queue/main/pr-10-{"2" * 40}', 'head_sha': SHA},
            {'id': 3, 'head_branch': f'gh-readonly-queue/main/pr-11-{"1" * 40}', 'head_sha': 'b1' * 20},
            {'id': 4, 'head_branch': f'gh-readonly-queue/main/pr-100-{"1" * 40}', 'head_sha': 'c1' * 20},
            {'id': 9, 'head_branch': f'gh-readonly-queue/main/pr-10-{"3" * 40}', 'head_sha': 'd1' * 20},
        ]
        self.assertEqual(ci_plan.superseded_runs(runs, 10, SHA, current_run=9), [1])


class FollowTests(unittest.TestCase):
    OWN_SHA = 'd' * 40
    REF = f'refs/heads/gh-readonly-queue/main/pr-10-{SHA}'

    def queue(self, own_sha=None, top_sha=TOP_SHA, top=True):
        entries = [entry(1, 10, 'bottom', 'main', sha=own_sha or self.OWN_SHA)]
        if top:
            entries.append(entry(2, 12, 'top', 'bottom', sha=top_sha))
        return entries

    def follow(self, rounds, merged=False, deadline_minutes=60):
        """Each round is (queue entries, CI gate check runs on the followed build)."""
        rounds = iter(rounds)
        current = {}
        clock = iter(range(0, 10_000_000, 60))

        def api(method, path, body=None):
            if method == 'POST':
                if 'mergeQueue' in body['query']:
                    step = next(rounds)
                    if isinstance(step, BaseException):
                        raise step
                    current['entries'], current['gates'] = step
                    return {'data': {'repository': {'mergeQueue': {'entries': {'nodes': current['entries']}}}}}
                self.assertEqual(body['variables']['number'], 10)
                return {'data': {'repository': {'pullRequest': {'merged': merged}}}}
            followed = next(e for e in current['entries'] if e['pullRequest']['number'] == 12)['headCommit']['oid']
            self.assertIn(f'commits/{followed}/check-runs?', path)
            self.assertIn('check_name=CI+gate', path)
            return {'check_runs': current['gates']}

        arguments = ci_plan.argparse.Namespace(branch='main', interval=0, deadline_minutes=deadline_minutes)
        environment = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_SHA': self.OWN_SHA,
                       'MERGE_GROUP_HEAD_REF': self.REF}
        with patch.dict(os.environ, environment), patch.object(ci_plan, 'github', return_value=api):
            return quietly(ci_plan.run_follow, arguments, clock=lambda: next(clock), pause=lambda seconds: None)

    def gate(self, status, conclusion=None):
        return [{'id': 1, 'name': 'CI gate', 'status': status, 'conclusion': conclusion, 'app': {'slug': 'github-actions'}}]

    def test_a_member_passes_once_the_build_it_follows_passes(self):
        self.assertEqual(self.follow([
            (self.queue(), []),
            (self.queue(), self.gate('in_progress')),
            (self.queue(), self.gate('completed', 'success')),
            (self.queue(), []),
        ]), 0)

    def test_a_member_follows_its_tops_new_build_when_the_queue_rebuilds_it(self):
        self.assertEqual(self.follow([
            (self.queue(), self.gate('in_progress')),
            (self.queue(top_sha='c' * 40), self.gate('completed', 'success')),
            (self.queue(top_sha='c' * 40), []),
        ]), 0)

    def test_a_passing_gate_counts_only_if_its_build_is_still_queued_after_it_is_read(self):
        rebuilt_meanwhile = [
            (self.queue(), self.gate('completed', 'success')),
            (self.queue(top_sha='c' * 40), []),
            (self.queue(top_sha='c' * 40), self.gate('completed', 'failure')),
            (self.queue(top_sha='c' * 40), []),
        ]
        self.assertEqual(self.follow(rebuilt_meanwhile), 1, 'the old build passed, the rebuilt one failed')
        removed_meanwhile = [(self.queue(), self.gate('completed', 'success')), (self.queue(top=False), [])]
        self.assertEqual(self.follow(removed_meanwhile), 1)
        merged_meanwhile = [(self.queue(), self.gate('completed', 'success')), ([], [])]
        self.assertEqual(self.follow(merged_meanwhile, merged=True), 0, 'the group merged with this entry in it')

    def test_a_member_fails_when_nothing_above_it_is_left_in_the_queue(self):
        self.assertEqual(self.follow([(self.queue(), []), (self.queue(top=False), [])]), 1)

    def test_a_member_waits_while_the_queue_rebuilds_the_member_it_follows(self):
        waiting = self.queue()
        waiting[1] = entry(2, 12, 'top', 'bottom', sha=TOP_SHA, state='QUEUED')
        no_commit = self.queue()
        no_commit[1]['headCommit'] = None
        self.assertEqual(self.follow([
            (self.queue(), self.gate('in_progress')),
            (waiting, []),
            (no_commit, []),
            (self.queue(top_sha='c' * 40), self.gate('completed', 'success')),
            (self.queue(top_sha='c' * 40), []),
        ]), 0)

    def test_a_member_fails_when_the_member_above_it_can_no_longer_merge(self):
        stuck = self.queue()
        stuck[1] = entry(2, 12, 'top', 'bottom', sha=TOP_SHA, state='UNMERGEABLE')
        self.assertEqual(self.follow([(self.queue(), []), (stuck, [])]), 1)

    def test_a_failed_poll_is_polled_again(self):
        self.assertEqual(self.follow([
            (self.queue(), []),
            SystemExit('POST graphql failed: 502'),
            (self.queue(), self.gate('completed', 'success')),
            (self.queue(), []),
        ]), 0)

    def test_a_member_whose_own_group_was_rebuilt_stops_waiting(self):
        self.assertEqual(self.follow([(self.queue(), []), (self.queue(own_sha='e' * 40), [])]), 1)

    def test_a_member_that_already_merged_with_its_group_passes(self):
        self.assertEqual(self.follow([(self.queue(), []), ([], [])], merged=True), 0)

    def test_a_member_that_left_the_queue_unmerged_fails(self):
        self.assertEqual(self.follow([(self.queue(), []), ([], [])], merged=False), 1)

    def test_a_member_follows_the_new_build_when_the_old_one_is_cancelled_by_a_rebuild(self):
        self.assertEqual(self.follow([
            (self.queue(), self.gate('completed', 'cancelled')),
            (self.queue(top_sha='c' * 40), []),
            (self.queue(top_sha='c' * 40), self.gate('completed', 'success')),
            (self.queue(top_sha='c' * 40), []),
        ]), 0)

    def test_a_member_fails_when_the_build_it_follows_fails_or_is_cancelled(self):
        for conclusion in ('failure', 'cancelled', 'timed_out'):
            with self.subTest(conclusion=conclusion):
                self.assertEqual(self.follow([(self.queue(), self.gate('completed', conclusion)), (self.queue(), [])]), 1)

    def test_a_member_stops_waiting_before_the_queue_gives_up_on_it(self):
        self.assertEqual(self.follow([(self.queue(), [])] * 100, deadline_minutes=3), 1)


class ChangeSelectionTests(unittest.TestCase):
    def metadata(self):
        names = {
            'lpm-cli': ['lpm-middle'],
            'lpm-middle': ['lpm-base'],
            'lpm-base': [],
            'lpm-leaf': ['lpm-http'],
            'lpm-http': [],
            'lpm-env-ffi': ['lpm-allocator'],
            'lpm-allocator': [],
            'lpm-workflows': [],
            'lpm-integration-tests': [],
        }
        return {'workspace_root': '/repo', 'packages': [
            {'name': name, 'manifest_path': f'/repo/crates/{name}/Cargo.toml',
             'dependencies': [{'name': dep, 'target': 'cfg(windows)', 'kind': 'dev'} for dep in deps]}
            for name, deps in names.items()]}

    def test_transitive_consumers_include_platform_dependencies_and_cli_workflows(self):
        mode, packages = ci_plan.select_pr(['crates/lpm-base/src/lib.rs'], self.metadata())
        self.assertEqual(mode, 'pr-cli')
        self.assertEqual(set(packages), {'lpm-base', 'lpm-middle', 'lpm-cli', 'lpm-workflows', 'lpm-http', 'lpm-integration-tests'})

    def test_leaf_changes_keep_integration_checks_without_building_cli_workflows(self):
        mode, packages = ci_plan.select_pr(['crates/lpm-allocator/src/a.rs', 'README.md'], self.metadata())
        self.assertEqual(mode, 'pr-leaf')
        self.assertEqual(set(packages), {'lpm-env-ffi', 'lpm-allocator', 'lpm-http', 'lpm-integration-tests'})

    def test_a_change_that_affects_both_the_cli_and_engine_keeps_the_full_tier(self):
        self.assertEqual(ci_plan.select_pr(['crates/lpm-allocator/src/a.rs', 'crates/lpm-cli/src/main.rs'],
                                           self.metadata()), ('pr', []))

    def test_regression_tests_alongside_a_crate_change_keep_the_affected_selection(self):
        metadata = self.metadata()
        for package in metadata['packages']:
            if package['name'] == 'lpm-workflows':
                package['manifest_path'] = '/repo/tests/workflows/Cargo.toml'
        paths = ['crates/lpm-base/src/lib.rs', 'crates/lpm-middle/tests/regression.rs',
                 'tests/workflows/tests/add.rs']
        self.assertEqual(ci_plan.select_pr(paths, metadata),
                         ci_plan.select_pr(paths[:1], metadata))
        self.assertEqual(ci_plan.select_pr(paths[2:], metadata)[0], 'pr-cli')

    def test_the_probe_compiled_by_another_crates_tests_runs_the_full_suite(self):
        metadata = self.metadata()
        metadata['packages'].append({'name': 'lpm-vault', 'dependencies': [],
                                     'manifest_path': '/repo/crates/lpm-vault/Cargo.toml'})
        self.assertEqual(ci_plan.select_pr(['crates/lpm-vault/src/freed_memory_probe.rs'], metadata), ('pr', []))

    def test_docs_only_fast_path_accepts_repo_docs_and_rejects_package_or_unclassified_paths(self):
        self.assertEqual(
            ci_plan.select_pr(
                ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'AGENTS.md',
                 'CLAUDE.md', 'RUST_CLIENT_DEFAULTS.md', 'AGENTS/security.md',
                 'docs/guide.md', 'docs/nested/guide.md'],
                self.metadata(),
            ),
            ('pr-docs', []),
        )
        for path in (
            'Cargo.lock', 'Cargo.toml', '.github/a.yml', 'scripts/ci/test.sh', 'crates/lpm-cli/build.rs',
            'crates/lpm-new/src/main.rs', 'crates/lpm-cli/Cargo.toml', 'tests/workflows/tests/fixtures/config.json',
            'npm/cli/README.md', 'crates/lpm-env-ffi/include/WORDLIST_NOTICE.md',
            'bench/fixtures/vitepress-docs/README.md', 'docs/../README.md', 'docs/.hidden.md', 'docs/guide.md\n',
        ):
            self.assertEqual(ci_plan.select_pr(['README.md', path], self.metadata()), ('pr', []), path)
        self.assertEqual(ci_plan.select_pr([], self.metadata()), ('pr', []))

    def test_docs_only_pull_request_skips_cargo_metadata(self):
        answers = [SHA + '\n', 'README.md\0docs/guide.md\0']
        with patch.object(ci_plan.subprocess, 'check_output', side_effect=answers) as read:
            self.assertEqual(ci_plan.pull_request_plan(SHA), ('pr-docs', []))
        self.assertEqual(read.call_count, 2)

    def test_empty_pull_request_diff_restores_the_full_tier(self):
        answers = [SHA + '\n', '']
        with patch.object(ci_plan.subprocess, 'check_output', side_effect=answers) as read:
            self.assertEqual(ci_plan.pull_request_plan(SHA), ('pr', []))
        self.assertEqual(read.call_count, 2)

    def test_the_plan_diffs_the_merge_result_against_the_base_and_reads_offline_metadata(self):
        answers = [SHA + '\n', 'crates/lpm-base/src/lib.rs\0', ci_plan.json.dumps(self.metadata())]
        with patch.object(ci_plan.subprocess, 'check_output', side_effect=answers) as read:
            self.assertEqual(ci_plan.pull_request_plan(SHA)[0], 'pr-cli')
        self.assertEqual(read.call_args_list[1].args[0], ('git', 'diff', '--name-only', '-z', '--no-renames', SHA, 'HEAD', '--'))
        self.assertIn('--offline', read.call_args_list[2].args[0])

    def test_git_or_metadata_errors_restore_the_full_tier(self):
        with patch.object(ci_plan.subprocess, 'check_output', side_effect=OSError('no git')):
            self.assertEqual(quietly(ci_plan.pull_request_plan, SHA), ('pr', []))

    def test_only_the_pinned_merge_parent_can_narrow_a_pull_request(self):
        with patch.object(ci_plan.subprocess, 'check_output', return_value=TOP_SHA + '\n'):
            self.assertEqual(quietly(ci_plan.pull_request_plan, SHA), ('pr', []))


class CompareDocsOnlyTests(unittest.TestCase):
    BASE = '1' * 40
    HEAD = '2' * 40

    def response(self, files, *, status='ahead', behind_by=0, merge_base=None):
        return {
            'status': status,
            'behind_by': behind_by,
            'merge_base_commit': {'sha': self.BASE if merge_base is None else merge_base},
            'files': files,
        }

    def test_strictly_ahead_docs_only_compare_passes(self):
        calls = []

        def api(method, path, body=None):
            calls.append((method, path))
            return self.response([
                {'filename': 'README.md', 'status': 'modified'},
                {'filename': 'docs/new.md', 'previous_filename': 'docs/old.md', 'status': 'renamed'},
            ])

        self.assertTrue(ci_plan.compare_docs_only(api, self.BASE, self.HEAD))
        self.assertEqual(calls, [('GET', f'repos/{{repo}}/compare/{self.BASE}...{self.HEAD}?per_page=1')])

    def test_invalid_zero_or_identical_shas_fail_closed_without_calling_api(self):
        def refuse(*args):
            self.fail('no API call expected')
        for base, head in (
            ('', self.HEAD),
            (self.BASE, ''),
            ('not-a-sha', self.HEAD),
            (ci_plan.ZERO_SHA, self.HEAD),
            (self.BASE, self.BASE),
        ):
            with self.subTest(base=base, head=head):
                self.assertFalse(ci_plan.compare_docs_only(refuse, base, head))

    def test_non_ahead_or_diverged_history_fails_closed(self):
        cases = (
            self.response([{'filename': 'README.md'}], status='diverged'),
            self.response([{'filename': 'README.md'}], status='behind'),
            self.response([{'filename': 'README.md'}], status='identical'),
            self.response([{'filename': 'README.md'}], behind_by=1),
            self.response([{'filename': 'README.md'}], merge_base='3' * 40),
        )
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertFalse(ci_plan.compare_docs_only(lambda *a, **k: payload, self.BASE, self.HEAD))

    def test_renames_involving_code_or_truncated_and_empty_file_lists_fail_closed(self):
        cases = (
            [],
            [{'filename': 'README.md'}] * ci_plan.COMPARE_FILE_LIMIT,
            [{'filename': 'README.md', 'previous_filename': 'crates/lpm-cli/src/main.rs', 'status': 'renamed'}],
            [{'filename': 'crates/lpm-cli/src/main.rs', 'previous_filename': 'README.md', 'status': 'renamed'}],
            [{'filename': 'README.md'}, {'filename': 'npm/cli/README.md'}],
            [{'filename': ''}],
            ['not-a-dict'],
        )
        for files in cases:
            with self.subTest(count=len(files), first=files[0] if files else None):
                payload = self.response(files)
                self.assertFalse(ci_plan.compare_docs_only(lambda *a, **k: payload, self.BASE, self.HEAD))


class PlanTests(unittest.TestCase):
    def plan(self, event, api=None, **environment):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            output.write_text('')
            env = {'GITHUB_EVENT_NAME': event, 'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_SHA': SHA, **environment}
            fallback = lambda *a, **k: self.fail('no API call expected')  # noqa: E731
            with patch.dict(os.environ, env, clear=False), patch.object(ci_plan, 'github', return_value=api or fallback):
                quietly(ci_plan.run_plan, ci_plan.argparse.Namespace(github_output=str(output)))
            return dict(line.split('=', 1) for line in output.read_text().splitlines())

    def test_a_pull_request_needs_no_api(self):
        self.assertEqual(self.plan('pull_request'), {
            'mode': 'pr', 'tier': 'true', 'platform': 'false', 'post_merge': 'false',
            'jobs': ci_plan.json.dumps(sorted(ci_plan.TIER))})

    def test_a_narrowed_pull_request_exports_its_packages_and_required_jobs(self):
        packages = ['lpm-env-ffi', 'lpm-http', 'lpm-integration-tests']
        with patch.object(ci_plan, 'pull_request_plan', return_value=('pr-leaf', packages)) as select:
            outputs = self.plan('pull_request', PR_BASE_SHA=SHA)
        select.assert_called_once_with(SHA)
        self.assertEqual(outputs, {
            'mode': 'pr-leaf', 'tier': 'false', 'platform': 'false', 'post_merge': 'false',
            'jobs': ci_plan.json.dumps(sorted(ci_plan.EXPECTED['pr-leaf'])),
            'packages': ' '.join(packages)})

    def test_a_queue_entry_cancels_the_runs_of_its_dead_merge_groups(self):
        cancelled = []

        def api(method, path, body=None):
            if method == 'GET':
                self.assertIn('event=merge_group', path)
                return {'workflow_runs': [
                    {'id': 5, 'head_branch': f'gh-readonly-queue/main/pr-10-{"1" * 40}', 'head_sha': 'e' * 40}]}
            cancelled.append(path)
            return {}

        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': '9',
               'MERGE_GROUP_HEAD_REF': f'gh-readonly-queue/main/pr-10-{SHA}'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'github', return_value=api):
            status = quietly(ci_plan.run_cancel, ci_plan.argparse.Namespace())
        self.assertEqual(status, 0)
        self.assertEqual(cancelled, ['repos/{repo}/actions/runs/5/cancel'] * 2,
                         'one cancel per status listed: queued and in progress')

    def test_one_failed_cancellation_does_not_stop_the_rest(self):
        cancelled = []

        def api(method, path, body=None):
            if method == 'GET':
                return {'workflow_runs': [
                    {'id': 5, 'head_branch': f'gh-readonly-queue/main/pr-10-{"1" * 40}', 'head_sha': 'e' * 40},
                    {'id': 6, 'head_branch': f'gh-readonly-queue/main/pr-10-{"2" * 40}', 'head_sha': 'f' * 40}]}
            if path.endswith('/runs/5/cancel'):
                raise SystemExit('POST cancel failed: 409 Cannot cancel a workflow run that is completed.')
            cancelled.append(path)
            return {}

        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': '9',
               'MERGE_GROUP_HEAD_REF': f'gh-readonly-queue/main/pr-10-{SHA}'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'github', return_value=api):
            self.assertEqual(quietly(ci_plan.run_cancel, ci_plan.argparse.Namespace()), 0)
        self.assertIn('repos/{repo}/actions/runs/6/cancel', cancelled)

    def test_an_unexpected_queue_ref_builds_for_itself(self):
        outputs = self.plan('merge_group', lambda *a, **k: {'workflow_runs': []},
                            MERGE_GROUP_HEAD_REF='refs/heads/gh-readonly-queue/main/something-new',
                            MERGE_GROUP_BASE_REF='refs/heads/main', MERGE_FREEZE='')
        self.assertEqual(outputs['mode'], 'queue')

    def test_cancelling_with_an_unexpected_queue_ref_only_warns(self):
        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': '9',
               'MERGE_GROUP_HEAD_REF': 'refs/heads/gh-readonly-queue/main/something-new'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'github', return_value=lambda *a, **k: {'workflow_runs': []}):
            self.assertEqual(quietly(ci_plan.run_cancel, ci_plan.argparse.Namespace()), 0)

    def test_a_failed_cancellation_only_warns(self):
        def api(method, path, body=None):
            raise SystemExit('GET runs failed: 503')
        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_TOKEN': 't', 'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': '9',
               'MERGE_GROUP_HEAD_REF': f'gh-readonly-queue/main/pr-10-{SHA}'}
        with patch.dict(os.environ, env), patch.object(ci_plan, 'github', return_value=api):
            self.assertEqual(quietly(ci_plan.run_cancel, ci_plan.argparse.Namespace()), 0)

    def test_the_plan_writes_nothing(self):
        def api(method, path, body=None):
            self.assertEqual(method if path != 'graphql' else 'GET', 'GET', f'the plan wrote {path}')
            if path == 'graphql':
                return {'data': {'repository': {'mergeQueue': {'entries': {'nodes': []}}}}}
            return {'workflow_runs': [
                {'id': 5, 'head_branch': f'gh-readonly-queue/main/pr-10-{"1" * 40}', 'head_sha': 'e' * 40}]}
        self.plan('merge_group', api, MERGE_GROUP_HEAD_REF=f'gh-readonly-queue/main/pr-10-{SHA}',
                  MERGE_GROUP_BASE_REF='refs/heads/main', MERGE_FREEZE='', GITHUB_RUN_ID='9')

    def test_a_stack_member_in_the_queue_follows_the_top_build(self):
        entries = [entry(1, 10, 'bottom', 'main'), entry(2, 11, 'top', 'bottom', sha=TOP_SHA)]

        def api(method, path, body=None):
            if method == 'GET':
                return {'workflow_runs': []}
            self.assertEqual(path, 'graphql')
            self.assertEqual(body['variables'], {'owner': 'o', 'name': 'r', 'branch': 'main'})
            return {'data': {'repository': {'mergeQueue': {'entries': {'nodes': entries}}}}}

        outputs = self.plan('merge_group', api, MERGE_GROUP_HEAD_REF=f'refs/heads/gh-readonly-queue/main/pr-10-{SHA}',
                            MERGE_GROUP_BASE_REF='refs/heads/main', MERGE_FREEZE='')
        self.assertEqual((outputs['mode'], outputs['tier'], outputs['platform']), ('follow', 'false', 'false'))

    def test_a_freeze_fails_the_queue_without_reading_it(self):
        def api(method, path, body=None):
            if path == 'graphql':
                self.fail('the queue must not be read')
            return {'workflow_runs': []}
        outputs = self.plan('merge_group', api,
                            MERGE_GROUP_HEAD_REF=f'gh-readonly-queue/main/pr-10-{SHA}',
                            MERGE_GROUP_BASE_REF='refs/heads/main', MERGE_FREEZE='0.90.0 is being promoted')
        self.assertEqual(outputs['mode'], 'frozen')

    def push_api(self, jobs):
        def api(method, path, body=None):
            if '/actions/workflows/ci.yml/runs?' in path:
                for expected in ('event=merge_group', f'head_sha={SHA}'):
                    self.assertIn(expected, path)
                self.assertNotIn('status=', path, 'the queue run may still be finishing when main is pushed')
                return {'workflow_runs': [{'id': 77}]}
            if '/actions/runs/77/jobs?' in path:
                return {'jobs': jobs}
            self.fail(f'unexpected call {path}')
        return api

    BUILT = [{'name': 'Plan', 'conclusion': 'success'}, {'name': 'Lint', 'conclusion': 'success'},
             {'name': 'windows-filesystem / Windows filesystem release gate', 'conclusion': 'success'},
             {'name': 'CI gate', 'conclusion': 'success'}]

    def test_a_push_the_queue_built_and_passed_only_mirrors_it(self):
        self.assertEqual(self.plan('push', self.push_api(self.BUILT))['mode'], 'mirror',
                         'a lockfile change too: the daily run refreshes caches, not an hour of repeated tests')

    def test_a_push_whose_queue_run_only_followed_runs_everything(self):
        followed = [{'name': 'Plan', 'conclusion': 'success'}, {'name': 'Lint', 'conclusion': 'skipped'},
                    {'name': "Cancel this entry's dead merge groups", 'conclusion': 'success'},
                    {'name': 'CI gate', 'conclusion': 'success'}]
        self.assertEqual(self.plan('push', self.push_api(followed))['mode'], 'full')



    def test_a_push_runs_everything_when_the_queue_cannot_be_asked(self):
        def api(method, path, body=None):
            raise SystemExit('GET runs failed: 503')
        self.assertEqual(self.plan('push', api)['mode'], 'full')

    def test_a_queue_entry_builds_for_itself_when_the_queue_cannot_be_read(self):
        def api(method, path, body=None):
            raise SystemExit(f'{method} {path} failed: 502')
        outputs = self.plan('merge_group', api, MERGE_GROUP_HEAD_REF=f'gh-readonly-queue/main/pr-10-{SHA}',
                            MERGE_GROUP_BASE_REF='refs/heads/main', MERGE_FREEZE='')
        self.assertEqual(outputs['mode'], 'queue')

    def test_a_push_the_queue_never_tested_runs_everything(self):
        self.assertEqual(self.plan('push', lambda *a, **k: {'workflow_runs': []})['mode'], 'full')

    def test_a_docs_only_merge_group_skips_builds(self):
        base = '1' * 40

        def api(method, path, body=None):
            if path == 'graphql':
                return {'data': {'repository': {'mergeQueue': {'entries': {'nodes': []}}}}}
            if f'/compare/{base}...{SHA}' in path:
                return {
                    'status': 'ahead', 'behind_by': 0,
                    'merge_base_commit': {'sha': base},
                    'files': [{'filename': 'README.md', 'status': 'modified'}],
                }
            self.fail(f'unexpected call {path}')

        outputs = self.plan('merge_group', api,
                            MERGE_GROUP_HEAD_REF=f'gh-readonly-queue/main/pr-10-{SHA}',
                            MERGE_GROUP_BASE_REF='refs/heads/main',
                            MERGE_GROUP_BASE_SHA=base, MERGE_FREEZE='')
        self.assertEqual(outputs, {
            'mode': 'queue-docs', 'tier': 'false', 'platform': 'false', 'post_merge': 'false', 'jobs': '[]'})

    def test_a_merge_group_batched_with_code_runs_the_full_queue_tier(self):
        base = '1' * 40

        def api(method, path, body=None):
            if path == 'graphql':
                return {'data': {'repository': {'mergeQueue': {'entries': {'nodes': []}}}}}
            if f'/compare/{base}...{SHA}' in path:
                return {
                    'status': 'ahead', 'behind_by': 0,
                    'merge_base_commit': {'sha': base},
                    'files': [{'filename': 'README.md'}, {'filename': 'crates/lpm-cli/src/main.rs'}],
                }
            self.fail(f'unexpected call {path}')

        outputs = self.plan('merge_group', api,
                            MERGE_GROUP_HEAD_REF=f'gh-readonly-queue/main/pr-10-{SHA}',
                            MERGE_GROUP_BASE_REF='refs/heads/main',
                            MERGE_GROUP_BASE_SHA=base, MERGE_FREEZE='')
        self.assertEqual(outputs['mode'], 'queue')

    def test_a_merge_group_compare_error_falls_back_to_full_queue_tier(self):
        base = '1' * 40

        def api(method, path, body=None):
            if path == 'graphql':
                return {'data': {'repository': {'mergeQueue': {'entries': {'nodes': []}}}}}
            raise SystemExit('GET compare failed: 503')

        outputs = self.plan('merge_group', api,
                            MERGE_GROUP_HEAD_REF=f'gh-readonly-queue/main/pr-10-{SHA}',
                            MERGE_GROUP_BASE_REF='refs/heads/main',
                            MERGE_GROUP_BASE_SHA=base, MERGE_FREEZE='')
        self.assertEqual(outputs['mode'], 'queue')

    def test_a_docs_only_push_on_green_main_gets_push_docs(self):
        before = '1' * 40

        def api(method, path, body=None):
            if f'/compare/{before}...{SHA}' in path:
                return {
                    'status': 'ahead', 'behind_by': 0,
                    'merge_base_commit': {'sha': before},
                    'files': [{'filename': 'README.md', 'status': 'modified'}],
                }
            if '/actions/workflows/ci.yml/runs?' in path:
                self.assertIn('event=push', path)
                self.assertIn('branch=main', path)
                self.assertIn(f'head_sha={before}', path)
                return {'workflow_runs': [{'id': 91, 'event': 'push', 'head_branch': 'main',
                                           'head_sha': before, 'run_attempt': 1}]}
            if '/actions/runs/91/attempts/1/jobs?' in path:
                return {'jobs': [{'name': 'CI gate', 'status': 'completed', 'conclusion': 'success',
                                  'head_sha': before}]}
            self.fail(f'unexpected call {path}')

        outputs = self.plan('push', api, PUSH_BEFORE_SHA=before, GITHUB_REF_NAME='main')
        self.assertEqual(outputs, {
            'mode': 'push-docs', 'tier': 'false', 'platform': 'false', 'post_merge': 'false', 'jobs': '[]'})

    def test_a_docs_only_push_never_masks_a_red_parent_commit_on_main(self):
        before = '1' * 40

        def api(method, path, body=None):
            if f'/compare/{before}...{SHA}' in path:
                return {
                    'status': 'ahead', 'behind_by': 0,
                    'merge_base_commit': {'sha': before},
                    'files': [{'filename': 'README.md', 'status': 'modified'}],
                }
            if f'event=push' in path and f'head_sha={before}' in path:
                return {'workflow_runs': [{'id': 91, 'event': 'push', 'head_branch': 'main',
                                           'head_sha': before, 'run_attempt': 1}]}
            if '/actions/runs/91/attempts/1/jobs?' in path:
                return {'jobs': [{'name': 'CI gate', 'status': 'completed', 'conclusion': 'failure',
                                  'head_sha': before}]}
            if 'event=merge_group' in path:
                return {'workflow_runs': []}
            self.fail(f'unexpected call {path}')

        outputs = self.plan('push', api, PUSH_BEFORE_SHA=before, GITHUB_REF_NAME='main')
        self.assertEqual(outputs['mode'], 'full')

    def test_a_code_push_skips_parent_gate_lookup_and_uses_mirror_when_built_in_queue(self):
        before = '1' * 40

        def api(method, path, body=None):
            if f'/compare/{before}...{SHA}' in path:
                return {
                    'status': 'ahead', 'behind_by': 0,
                    'merge_base_commit': {'sha': before},
                    'files': [{'filename': 'crates/lpm-cli/src/main.rs'}],
                }
            if 'event=merge_group' in path:
                return {'workflow_runs': [{'id': 77}]}
            if '/actions/runs/77/jobs?' in path:
                return {'jobs': self.BUILT}
            self.fail(f'unexpected call {path}')

        outputs = self.plan('push', api, PUSH_BEFORE_SHA=before, GITHUB_REF_NAME='main')
        self.assertEqual(outputs['mode'], 'mirror')


class WorkflowAgreementTests(unittest.TestCase):
    def test_the_jobs_mirror_evidence_reads_exist_in_the_workflow(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        plan = re.search(r'^  plan:\n((?:    .*\n|\n)+)', workflow, re.M).group(1)
        gate = re.search(r'^  gate:\n((?:    .*\n|\n)+)', workflow, re.M).group(1)
        self.assertIn(f'    name: {ci_plan.GATE}\n', gate)
        lint = re.search(r'^  lint:\n((?:    .*\n|\n)+)', workflow, re.M).group(1)
        self.assertIn('    name: Lint\n', lint)
        windows = re.search(r'^  windows-filesystem:\n((?:    .*\n|\n)+)', workflow, re.M).group(1)
        self.assertIn('    uses: ./.github/workflows/windows-filesystem-gate.yml\n', windows)
        gate_workflow = (ROOT / '.github/workflows/windows-filesystem-gate.yml').read_text()
        self.assertIn('    name: Windows filesystem release gate\n', gate_workflow)
        self.assertEqual(set(ci_plan.BUILD_EVIDENCE),
                         {'Lint', 'windows-filesystem / Windows filesystem release gate'})
        self.assertIn('MERGE_GROUP_BASE_SHA: ${{ github.event.merge_group.base_sha }}', plan)
        self.assertIn('PUSH_BEFORE_SHA: ${{ github.event.before }}', plan)

    def test_the_gate_waits_for_every_job_the_modes_name(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        gate = re.search(r'^  gate:\n((?:    .*\n|\n)+)', workflow, re.M)
        self.assertIsNotNone(gate, 'ci.yml has no gate job')
        needs = re.search(r'^    needs: \[([^\]]+)\]$', gate.group(1), re.M).group(1)
        jobs = {job.strip() for job in needs.split(',')}
        named = ci_plan.TIER | ci_plan.PLATFORM | ci_plan.POST_MERGE | set(ci_plan.RETRIED_BY.values()) | {'plan'}
        self.assertEqual(jobs, named)
        for job in named:
            self.assertRegex(workflow, rf'(?m)^  {re.escape(job)}:$', f'ci.yml has no {job} job')


    def test_each_retry_reruns_its_job_only_when_no_runner_ever_started_it(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()

        def block(text, job):
            found = re.search(rf'^  {re.escape(job)}:\n((?:    .*\n|\n)+)', text, re.M)
            self.assertIsNotNone(found, f'no {job} job')
            return found.group(1)

        def line(text, key):
            found = re.search(rf'^    {key}: (.*)$', text, re.M)
            return found.group(1) if found else None

        def calls(text):
            return re.findall(r'^    with:\n(?:      .*\n)+', text, re.M)

        for job, retry in ci_plan.RETRIED_BY.items():
            with self.subTest(job=job):
                first, second = block(workflow, job), block(workflow, retry)
                self.assertEqual(line(second, 'needs'), job)
                self.assertEqual(line(second, 'if'), f"${{{{ !cancelled() && needs.{job}.result == 'abandoned' }}}}")
                uses = line(first, 'uses')
                if uses:
                    self.assertEqual(line(second, 'uses'), uses)
                    self.assertEqual(calls(second), calls(first), 'the retry must run the same suite')
                    self.assertNotRegex(first, r'(?m)^      suite:', 'the first attempt runs the default suite')
                    reusable = (ROOT / uses.removeprefix('./')).read_text()
                    default = re.search(r'^      suite:\n(?:        .*\n)*?        default: (\S+)$', reusable, re.M).group(1)
                    name = re.search(r'^    name: (.*)$', reusable.split('\njobs:\n', 1)[1], re.M).group(1)
                    self.assertEqual(f"{job} / {name.replace('${{ inputs.suite }}', default)}", ci_plan.FIRST_ATTEMPT[job],
                                     'the gate looks the first attempt up by this name')
                else:
                    for key in ('runs-on', 'timeout-minutes'):
                        self.assertEqual(line(second, key), line(first, key))
                    self.assertEqual(line(first, 'steps'), f'&{job}-steps')
                    self.assertEqual(line(second, 'steps'), f'*{job}-steps', 'the retry must run the same steps')
                    self.assertEqual(line(first, 'name'), ci_plan.FIRST_ATTEMPT[job], 'the gate looks the first attempt up by this name')


if __name__ == '__main__':
    unittest.main()
