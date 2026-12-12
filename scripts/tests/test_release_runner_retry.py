import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/ci'))
spec = importlib.util.spec_from_file_location('release_runner_retry', ROOT / 'scripts/ci/release-runner-retry.py')
retry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retry)

REPO = 'lpm-dev/rust-client'
RUN = 48860929266
NOT_ACQUIRED = 'The job was not acquired by Runner of type hosted even after multiple attempts'
CAPACITY = 'Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.'


def release_run(run_id=RUN, attempt=1, status='completed', conclusion='failure', event='schedule',
                title='Release nightly full (scheduled)', number=305, created='2026-12-11T19:41:48Z', **extra):
    return {
        'id': run_id, 'run_attempt': attempt, 'status': status, 'conclusion': conclusion, 'event': event,
        'display_title': title, 'run_number': number, 'created_at': created, 'workflow_id': 250484828,
        'path': '.github/workflows/release.yml', 'head_branch': 'main',
        'head_repository': {'full_name': REPO}, **extra,
    }


def job(job_id, name, conclusion='success', runner_id=7, steps=('Set up job',), status='completed'):
    return {'id': job_id, 'name': name, 'status': status, 'conclusion': conclusion, 'runner_id': runner_id,
            'steps': [{'name': step} for step in steps]}


def lost(job_id, name):
    return job(job_id, name, conclusion='cancelled', runner_id=0, steps=())


METADATA = job(1, 'Resolve release metadata')
PREFLIGHT = 'release-preflight / macOS signing and notarization credentials'
BUILD = 'Build aarch64-apple-darwin'


class FakeGitHub:
    """Serves each run's states in order, the last one repeating, and the
    jobs of the attempt it last served, in order too when given as a list of
    lists; a rerun moves the run to its next attempt's states."""

    def __init__(self, runs, jobs, annotations=None, attempts=None, newer=()):
        self.runs = {run_id: list(states) for run_id, states in runs.items()}
        self.jobs = jobs
        self.annotations = annotations or {}
        self.attempts = attempts or {}
        self.newer = list(newer)
        self.served = {}
        self.calls = []
        self.writes = []

    def current(self, run_id):
        states = self.runs[run_id]
        self.served[run_id] = states.pop(0) if len(states) > 1 else states[0]
        return self.served[run_id]

    def jobs_of(self, run_id):
        attempt = (self.served.get(run_id) or self.runs[run_id][0])['run_attempt']
        entry = self.jobs.get((run_id, attempt), self.jobs.get(run_id, []))
        if entry and isinstance(entry[0], list):
            return entry.pop(0) if len(entry) > 1 else entry[0]
        return entry

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        if method == 'POST':
            self.writes.append((path, body))
            if path.endswith('/rerun-failed-jobs'):
                run_id = int(path.split('/')[-2])
                self.runs[run_id] = list(self.attempts[run_id].pop(0))
            return {}
        parsed = urllib.parse.urlparse(path)
        parts = parsed.path.split('/')
        if parts[-1] == 'annotations':
            return self.annotations.get(int(parts[-2]), [])
        if parts[-1] == 'jobs':
            return {'jobs': self.jobs_of(int(parts[-2]))}
        if parts[-1] == 'runs' and 'workflows' in parts:
            query = urllib.parse.parse_qs(parsed.query)
            assert query['branch'] == ['main'] and query['created'][0].startswith('>'), path
            return {'workflow_runs': [self.current(other['id']) if other['id'] in self.runs else other
                                      for other in self.newer]}
        return self.current(int(parts[-1]))


class Clock:
    def __init__(self):
        self.now = 0.0
        self.pauses = []

    def __call__(self):
        return self.now

    def pause(self, seconds):
        self.pauses.append(seconds)
        self.now += seconds


def watch(api, deadline=330 * 60, clock=None):
    clock = clock or Clock()
    logs = []
    outcome = retry.Watch(api, RUN, REPO, deadline, clock=clock, pause=clock.pause, log=logs.append).watch()
    return outcome, logs, clock


def reruns(api):
    return [path for path, _ in api.writes if path.endswith('/rerun-failed-jobs')]


class TriageTests(unittest.TestCase):
    def test_a_job_github_never_started_is_lost_and_any_other_unpassed_job_failed(self):
        jobs = [METADATA, job(2, 'skipped', conclusion='skipped'), lost(3, PREFLIGHT),
                job(4, 'Build x86_64-unknown-linux-gnu', conclusion='failure'),
                job(5, 'timed out after starting', conclusion='cancelled')]
        found, failed = retry.triage(jobs)
        self.assertEqual([j['id'] for j in found], [3])
        self.assertEqual([j['id'] for j in failed], [4, 5])

    def test_a_cancelled_job_that_had_a_runner_or_ran_a_step_was_started(self):
        self.assertFalse(retry.never_started(job(1, 'x', conclusion='cancelled', runner_id=9, steps=())))
        self.assertFalse(retry.never_started(job(1, 'x', conclusion='cancelled', runner_id=0, steps=('Set up job',))))
        self.assertTrue(retry.never_started(lost(1, 'x')))


class NightlyTests(unittest.TestCase):
    def test_scheduled_runs_and_dispatched_full_nightlies_are_nightly(self):
        self.assertTrue(retry.nightly(release_run(event='schedule', title='Release')))
        self.assertTrue(retry.nightly(release_run(event='workflow_dispatch', title='Release nightly full')))

    def test_stable_runs_and_nightly_recovery_runs_are_not(self):
        self.assertFalse(retry.nightly(release_run(event='workflow_dispatch', title='Release stable candidate 0.91.0')))
        self.assertFalse(retry.nightly(release_run(event='workflow_dispatch',
                                                   title='Release nightly npm-publish-only 0.91.0-nightly.20261212.306.dbf807b')))

    def test_build_state_follows_the_metadata_job(self):
        running = release_run(status='in_progress', conclusion=None)
        self.assertIsNone(retry.build_state(running, [job(1, 'Resolve release metadata', status='in_progress', conclusion=None)]))
        self.assertIsNone(retry.build_state(running, [METADATA]))
        self.assertEqual(retry.build_state(running, [METADATA, job(2, 'Release verification', status='queued', conclusion=None)]), 'building')
        self.assertEqual(retry.build_state(running, [METADATA, job(2, 'Release verification', conclusion='skipped')]), 'skipped')
        self.assertEqual(retry.build_state(release_run(conclusion='cancelled'), []), 'skipped', 'a run cancelled before it started built nothing')
        self.assertEqual(retry.build_state(running, [job(1, 'Resolve release metadata', conclusion='failure')]), 'skipped')


class WatchTests(unittest.TestCase):
    def test_a_job_that_found_no_runner_is_rerun_and_the_next_attempt_watched_until_it_passes(self):
        api = FakeGitHub(
            runs={RUN: [release_run()]},
            jobs={(RUN, 1): [METADATA, lost(2, PREFLIGHT)], (RUN, 2): [METADATA, job(2, PREFLIGHT)]},
            annotations={2: [{'message': NOT_ACQUIRED}, {'message': CAPACITY}]},
            attempts={RUN: [[release_run(attempt=2, status='queued', conclusion=None),
                             release_run(attempt=2, status='in_progress', conclusion=None),
                             release_run(attempt=2, conclusion='success')]]})
        outcome, logs, _ = watch(api)
        self.assertEqual(reruns(api), [f'repos/{{repo}}/actions/runs/{RUN}/rerun-failed-jobs'])
        self.assertIn('attempt 2 ended success', outcome)
        self.assertTrue(any(PREFLIGHT in line and line.startswith('::notice::') for line in logs))

    def test_a_run_still_going_is_watched_until_it_ends(self):
        api = FakeGitHub(runs={RUN: [release_run(status='in_progress', conclusion=None)] * 3 + [release_run(conclusion='success')]},
                         jobs={RUN: [METADATA]})
        outcome, _, clock = watch(api)
        self.assertEqual(reruns(api), [])
        self.assertEqual(clock.pauses, [retry.POLL_SECONDS] * 3)
        self.assertIn('ended success', outcome)

    def test_a_run_that_failed_for_another_reason_is_left_alone(self):
        api = FakeGitHub(runs={RUN: [release_run()]},
                         jobs={RUN: [METADATA, lost(2, PREFLIGHT), job(3, 'Build x86_64-unknown-linux-gnu', conclusion='failure')]},
                         annotations={2: [{'message': NOT_ACQUIRED}]})
        outcome, _, _ = watch(api)
        self.assertEqual(reruns(api), [])
        self.assertIn('Build x86_64-unknown-linux-gnu (failure)', outcome)

    def test_a_job_cancelled_after_it_started_is_never_rerun(self):
        api = FakeGitHub(runs={RUN: [release_run()]},
                         jobs={RUN: [METADATA, lost(2, PREFLIGHT), job(3, BUILD, conclusion='cancelled')]},
                         annotations={2: [{'message': NOT_ACQUIRED}]})
        outcome, _, _ = watch(api)
        self.assertEqual(reruns(api), [])
        self.assertIn('another reason', outcome)

    def test_a_queued_job_cancelled_without_githubs_missing_runner_report_is_left_alone(self):
        api = FakeGitHub(runs={RUN: [release_run()]}, jobs={RUN: [METADATA, lost(2, PREFLIGHT)]},
                         annotations={2: [{'message': 'The operation was canceled.'}]})
        outcome, _, _ = watch(api)
        self.assertEqual(reruns(api), [])
        self.assertIn('no job that found no runner', outcome)

    def test_cancelled_and_successful_runs_are_left_alone(self):
        for conclusion in ('cancelled', 'success'):
            api = FakeGitHub(runs={RUN: [release_run(conclusion=conclusion)]}, jobs={RUN: [lost(2, PREFLIGHT)]},
                             annotations={2: [{'message': NOT_ACQUIRED}]})
            outcome, _, _ = watch(api)
            self.assertEqual(reruns(api), [], conclusion)
            self.assertIn(f'ended {conclusion}', outcome)

    def test_later_reruns_wait_longer_and_the_last_attempt_gives_up(self):
        last = retry.MAX_ATTEMPTS
        api = FakeGitHub(
            runs={RUN: [release_run(attempt=2)]},
            jobs={RUN: [METADATA, lost(2, BUILD)]},
            annotations={2: [{'message': NOT_ACQUIRED}]},
            attempts={RUN: [[release_run(attempt=n)] for n in range(3, last + 1)]})
        outcome, logs, clock = watch(api)
        self.assertEqual(len(reruns(api)), last - 2)
        backoffs = [pause for pause in clock.pauses if pause >= 60]
        self.assertEqual(backoffs, [minutes * 60 for minutes in retry.BACKOFF_MINUTES[1:last - 1]])
        self.assertIn(f'after {last} attempts', outcome)
        self.assertTrue(any(line.startswith('::warning::') for line in logs))

    def test_no_rerun_starts_when_github_is_slow_to_show_the_new_attempt(self):
        api = FakeGitHub(
            runs={RUN: [release_run()]},
            jobs={RUN: [METADATA, lost(2, PREFLIGHT)]},
            annotations={2: [{'message': NOT_ACQUIRED}]},
            attempts={RUN: [[release_run()] * 3 + [release_run(attempt=2, conclusion='success')]]})
        outcome, _, _ = watch(api)
        self.assertEqual(len(reruns(api)), 1, 'a run that still shows its old attempt must not be rerun twice')
        self.assertIn('attempt 2 ended success', outcome)

    def test_a_rerun_that_never_shows_a_new_attempt_fails_loudly(self):
        api = FakeGitHub(runs={RUN: [release_run()]}, jobs={RUN: [METADATA, lost(2, PREFLIGHT)]},
                         annotations={2: [{'message': NOT_ACQUIRED}]}, attempts={RUN: [[release_run()]]})
        with self.assertRaises(SystemExit):
            watch(api)
        self.assertEqual(len(reruns(api)), 1)

    def test_the_watch_is_handed_to_a_new_run_before_the_job_times_out(self):
        api = FakeGitHub(runs={RUN: [release_run(status='in_progress', conclusion=None)]}, jobs={RUN: [METADATA]})
        outcome, _, clock = watch(api, deadline=10 * 60)
        self.assertEqual(api.writes, [(f'repos/{{repo}}/actions/workflows/{retry.RETRY_WORKFLOW}/dispatches',
                                       {'ref': 'main', 'inputs': {'run_id': str(RUN)}})])
        self.assertLessEqual(clock.now, 10 * 60)
        self.assertIn('Handed the watch', outcome)

    def test_a_backoff_that_would_outlast_the_job_hands_off_instead(self):
        api = FakeGitHub(runs={RUN: [release_run(attempt=3)]}, jobs={RUN: [METADATA, lost(2, PREFLIGHT)]},
                         annotations={2: [{'message': NOT_ACQUIRED}]})
        outcome, _, clock = watch(api, deadline=15 * 60)
        self.assertEqual(reruns(api), [])
        self.assertEqual(clock.pauses, [])
        self.assertIn('Handed the watch', outcome)

    def test_only_release_runs_on_main_are_watched(self):
        for change in ({'path': '.github/workflows/ci.yml'}, {'head_branch': 'feature'},
                       {'head_repository': {'full_name': 'someone/fork'}}, {'event': 'pull_request'}):
            api = FakeGitHub(runs={RUN: [release_run(**change)]}, jobs={RUN: [lost(2, PREFLIGHT)]},
                             annotations={2: [{'message': NOT_ACQUIRED}]})
            with self.assertRaises(SystemExit, msg=str(change)):
                watch(api)
            self.assertEqual(api.writes, [])


class NewerNightlyTests(unittest.TestCase):
    NEWER = 49009415763

    def failed_nightly(self, newer_states, newer_jobs):
        return FakeGitHub(
            runs={RUN: [release_run()], self.NEWER: newer_states},
            jobs={RUN: [METADATA, lost(2, PREFLIGHT)], self.NEWER: newer_jobs},
            annotations={2: [{'message': NOT_ACQUIRED}]},
            attempts={RUN: [[release_run(attempt=2, conclusion='success')]]},
            newer=[release_run(run_id=self.NEWER, number=306, created='2026-12-12T18:21:29Z')])

    def test_a_nightly_is_not_rerun_once_a_newer_nightly_builds(self):
        api = self.failed_nightly([release_run(run_id=self.NEWER, number=306, status='in_progress', conclusion=None)],
                                  [METADATA, job(5, 'Release verification', status='in_progress', conclusion=None)])
        outcome, _, _ = watch(api)
        self.assertEqual(reruns(api), [])
        self.assertIn(str(self.NEWER), outcome)

    def test_a_nightly_is_rerun_when_the_newer_nightly_skipped(self):
        api = self.failed_nightly([release_run(run_id=self.NEWER, number=306, conclusion='success')],
                                  [METADATA, job(5, 'Release verification', conclusion='skipped')])
        outcome, _, _ = watch(api)
        self.assertEqual(len(reruns(api)), 1)
        self.assertIn('attempt 2 ended success', outcome)

    def test_the_watch_waits_for_a_newer_nightly_to_decide(self):
        deciding = release_run(run_id=self.NEWER, number=306, status='in_progress', conclusion=None)
        api = self.failed_nightly([deciding, deciding, release_run(run_id=self.NEWER, number=306, conclusion='success')],
                                  [[job(1, 'Resolve release metadata', status='in_progress', conclusion=None)],
                                   [job(1, 'Resolve release metadata', status='in_progress', conclusion=None)],
                                   [METADATA, job(5, 'Release verification', conclusion='skipped')]])
        outcome, _, clock = watch(api)
        self.assertEqual(len(reruns(api)), 1)
        self.assertIn(retry.DECISION_POLL_SECONDS, clock.pauses)

    def test_a_newer_nightly_still_deciding_after_the_wait_counts_as_building(self):
        deciding = release_run(run_id=self.NEWER, number=306, status='queued', conclusion=None)
        api = self.failed_nightly([deciding], [])
        outcome, _, clock = watch(api)
        self.assertEqual(reruns(api), [])
        self.assertLessEqual(sum(clock.pauses), retry.DECISION_SECONDS)
        self.assertIn(str(self.NEWER), outcome)

    def test_a_stable_candidate_is_rerun_whatever_nightlies_do(self):
        api = self.failed_nightly([release_run(run_id=self.NEWER, number=306, status='in_progress', conclusion=None)],
                                  [METADATA, job(5, 'Release verification', status='in_progress', conclusion=None)])
        api.runs[RUN] = [release_run(event='workflow_dispatch', title='Release stable candidate 0.91.0')]
        api.attempts[RUN] = [[release_run(attempt=2, event='workflow_dispatch', title='Release stable candidate 0.91.0',
                                          conclusion='success')]]
        watch(api)
        self.assertEqual(len(reruns(api)), 1)
        self.assertFalse(any('/workflows/' in path for _, path in api.calls), 'a stable run needs no nightly lookup')


class MainTests(unittest.TestCase):
    def test_the_run_id_must_be_a_run_id(self):
        for value in ('0', '12; rm -rf /', 'abc', ''):
            with patch.object(sys, 'argv', ['release-runner-retry.py', '--run-id', value]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                retry.main()

    def test_the_outcome_lands_in_the_job_summary(self):
        api = FakeGitHub(runs={RUN: [release_run(conclusion='success')]}, jobs={RUN: [METADATA]})
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory, 'summary.md')
            environment = {'GITHUB_REPOSITORY': REPO, 'GITHUB_TOKEN': 't', 'GITHUB_STEP_SUMMARY': str(summary)}
            with patch.dict(os.environ, environment), patch.object(retry, 'github', lambda *a, **k: api), \
                    patch.object(sys, 'argv', ['release-runner-retry.py', '--run-id', str(RUN)]), \
                    contextlib.redirect_stdout(io.StringIO()):
                retry.main()
            self.assertIn('ended success', summary.read_text())


if __name__ == '__main__':
    unittest.main()
