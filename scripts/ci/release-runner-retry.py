#!/usr/bin/env python3
"""Rerun the jobs of a Release run that GitHub never gave a runner.

When GitHub's macOS arm64 pool runs short, a job that finds no runner in 15
minutes ends cancelled with "The job was not acquired by Runner". It ran no
step, so running it again is always safe, and rerunning a run's failed jobs
keeps every job that passed.

This waits for the run to finish and reruns its failed jobs when every job
that didn't pass is one GitHub never started. It watches each new attempt the
same way until the run passes, fails for another reason, or has used its
attempts. Before its own job's time runs out, it hands the watch to a new run
of its workflow.

A nightly run is left alone once a newer nightly run builds: its rerun would
publish the older nightly after the newer one.
"""
import argparse
import os
import re
import sys
import time
import urllib.parse

from github_api import github

RELEASE_WORKFLOW = '.github/workflows/release.yml'
RETRY_WORKFLOW = 'release-runner-retry.yml'
RETRY_REF = 'main'
METADATA_JOB = 'Resolve release metadata'
NOT_ACQUIRED = re.compile(r'not acquired by runner', re.IGNORECASE)
# release.yml's run-name; scheduled runs from before it was set are titled
# just "Release".
NIGHTLY_TITLE = re.compile(r'^Release nightly full\b')
RUN_ID = re.compile(r'^[1-9][0-9]{0,18}$')

# A run gets at most this many attempts, its first included. A shortage can
# last an hour, so each automatic rerun waits a little longer than the last;
# the first goes at once, as the lost job has already waited 15 minutes.
MAX_ATTEMPTS = 6
BACKOFF_MINUTES = (0, 10, 20, 30, 40)
POLL_SECONDS = 120
NEW_ATTEMPT_SECONDS = 300
NEW_ATTEMPT_POLL_SECONDS = 10
DECISION_SECONDS = 900
DECISION_POLL_SECONDS = 30

PASSED = frozenset({'success', 'skipped', 'neutral'})


def never_started(job):
    """Whether GitHub gave up on a job before any runner took it."""
    return (job.get('status') == 'completed' and job.get('conclusion') == 'cancelled'
            and not job.get('runner_id') and not job.get('steps'))


def triage(jobs):
    """A finished attempt's jobs that didn't pass, split into those GitHub
    never started and the rest."""
    lost, failed = [], []
    for job in jobs:
        if job.get('conclusion') in PASSED:
            continue
        (lost if never_started(job) else failed).append(job)
    return lost, failed


def nightly(run):
    """Whether a Release run builds and publishes a nightly."""
    return run.get('event') == 'schedule' or bool(NIGHTLY_TITLE.match(run.get('display_title') or ''))


def build_state(run, jobs):
    """'building' once a nightly run has gone past its metadata job,
    'skipped' when it decided not to build or never ran, and None while it is
    still deciding."""
    metadata = next((job for job in jobs if job.get('name') == METADATA_JOB), None)
    if metadata is None or metadata.get('status') != 'completed':
        return 'skipped' if run.get('status') == 'completed' else None
    if metadata.get('conclusion') != 'success':
        return 'skipped'
    rest = [job for job in jobs if job is not metadata]
    if any(job.get('conclusion') != 'skipped' for job in rest):
        return 'building'
    if rest or run.get('status') == 'completed':
        return 'skipped'
    return None


def check_release_run(run, repository):
    """Refuse any run but a Release run on this repository's main branch."""
    problems = []
    if run.get('path') != RELEASE_WORKFLOW:
        problems.append(f'it belongs to {run.get("path")}, not {RELEASE_WORKFLOW}')
    if run.get('head_branch') != 'main':
        problems.append(f'it ran on {run.get("head_branch")}, not main')
    if (run.get('head_repository') or {}).get('full_name') != repository:
        problems.append('it ran from another repository')
    if run.get('event') not in ('schedule', 'workflow_dispatch'):
        problems.append(f'a {run.get("event")} event started it')
    if problems:
        raise SystemExit(f'Run {run.get("id")} is not a Release run on main: {"; ".join(problems)}.')


class Watch:
    def __init__(self, api, run_id, repository, deadline, clock=time.monotonic, pause=time.sleep, log=print):
        self.api = api
        self.run_id = run_id
        self.repository = repository
        self.deadline = deadline
        self.clock = clock
        self.pause = pause
        self.log = log

    def run(self):
        return self.api('GET', f'repos/{{repo}}/actions/runs/{self.run_id}')

    def jobs(self, run_id):
        jobs, page = [], 1
        while True:
            batch = self.api('GET', f'repos/{{repo}}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}').get('jobs', [])
            jobs += batch
            if len(batch) < 100:
                return jobs
            page += 1

    def starved(self, job):
        """Whether GitHub says it found no runner for the job."""
        annotations = self.api('GET', f'repos/{{repo}}/check-runs/{job["id"]}/annotations?per_page=100')
        return any(NOT_ACQUIRED.search(note.get('message') or '') for note in annotations or [])

    def time_left(self, seconds):
        return self.clock() + seconds <= self.deadline

    def hand_off(self):
        self.api('POST', f'repos/{{repo}}/actions/workflows/{RETRY_WORKFLOW}/dispatches',
                 {'ref': RETRY_REF, 'inputs': {'run_id': str(self.run_id)}})
        return f'Handed the watch of run {self.run_id} to a new run of {RETRY_WORKFLOW} before this job\'s time ran out.'

    def newer_building_nightly(self, run):
        """A nightly run newer than `run` that builds, or None. A run still
        deciding counts as building once the wait for its decision is over:
        rerunning `run` beside it could publish the two nightlies out of
        order."""
        query = urllib.parse.urlencode({'branch': 'main', 'created': f'>{run["created_at"]}', 'per_page': 100})
        newer = self.api('GET', f'repos/{{repo}}/actions/workflows/{run["workflow_id"]}/runs?{query}').get('workflow_runs', [])
        newer = sorted((other for other in newer if other.get('run_number', 0) > run['run_number'] and nightly(other)),
                       key=lambda other: other['run_number'])
        decide_by = self.clock() + DECISION_SECONDS
        for other in newer:
            while True:
                state = build_state(other, self.jobs(other['id']))
                if state == 'building':
                    return other
                if state == 'skipped':
                    break
                if self.clock() + DECISION_POLL_SECONDS > min(decide_by, self.deadline):
                    return other
                self.pause(DECISION_POLL_SECONDS)
                other = self.api('GET', f'repos/{{repo}}/actions/runs/{other["id"]}')
        return None

    def rerun(self, run):
        attempt = run['run_attempt']
        self.api('POST', f'repos/{{repo}}/actions/runs/{self.run_id}/rerun-failed-jobs')
        waited = 0
        while waited < NEW_ATTEMPT_SECONDS:
            self.pause(NEW_ATTEMPT_POLL_SECONDS)
            waited += NEW_ATTEMPT_POLL_SECONDS
            current = self.run()
            if current['run_attempt'] > attempt:
                return current
        raise SystemExit(f'GitHub accepted the rerun of run {self.run_id}, but no attempt after {attempt} appeared.')

    def watch(self):
        run = self.run()
        check_release_run(run, self.repository)
        backed_off_for = None
        while True:
            attempt = run['run_attempt']
            if run['status'] != 'completed':
                if not self.time_left(POLL_SECONDS):
                    return self.hand_off()
                self.pause(POLL_SECONDS)
                run = self.run()
                continue
            if run.get('conclusion') != 'failure':
                return f'Run {self.run_id} attempt {attempt} ended {run.get("conclusion")}; nothing to rerun.'

            lost, failed = triage(self.jobs(self.run_id))
            if failed:
                names = ', '.join(sorted(f'{job["name"]} ({job.get("conclusion")})' for job in failed))
                return f'Run {self.run_id} attempt {attempt} failed for another reason, so it is left alone: {names}.'
            starved = [job for job in lost if self.starved(job)]
            if not starved:
                return f'Run {self.run_id} attempt {attempt} failed, but GitHub reported no job that found no runner.'
            names = ', '.join(sorted(job['name'] for job in starved))
            if attempt >= MAX_ATTEMPTS:
                self.log(f'::warning::Run {self.run_id} still found no runner after {attempt} attempts: {names}. '
                         f'Rerun its failed jobs by hand once the shortage passes.')
                return f'Gave up on run {self.run_id} after {attempt} attempts; GitHub found no runner for {names}.'
            if nightly(run):
                newer = self.newer_building_nightly(run)
                if newer is not None:
                    return (f'Run {self.run_id} is not rerun: newer nightly run {newer["id"]} builds, and rerunning '
                            f'this one would publish it after that one.')

            backoff = BACKOFF_MINUTES[min(attempt, len(BACKOFF_MINUTES)) - 1] * 60
            if backoff and backed_off_for != attempt:
                if not self.time_left(backoff + POLL_SECONDS):
                    return self.hand_off()
                self.log(f'GitHub found no runner for {names}; rerunning in {backoff // 60} minutes.')
                self.pause(backoff)
                backed_off_for = attempt
                run = self.run()
                continue

            self.log(f'::notice::GitHub found no runner for {names} in run {self.run_id} attempt {attempt}; '
                     f'rerunning its failed jobs.')
            run = self.rerun(run)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--run-id', required=True, help='the Release run to watch')
    parser.add_argument('--deadline-minutes', type=float, default=330,
                        help='hand the watch to a new run after this long')
    arguments = parser.parse_args()
    if not RUN_ID.fullmatch(arguments.run_id):
        raise SystemExit(f'--run-id must be a run ID, got {arguments.run_id!r}.')

    repository = os.environ['GITHUB_REPOSITORY']
    api = github(repository, os.environ['GITHUB_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'))
    deadline = time.monotonic() + arguments.deadline_minutes * 60
    outcome = Watch(api, int(arguments.run_id), repository, deadline).watch()
    print(outcome)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as file:
            file.write(f'{outcome}\n')


if __name__ == '__main__':
    sys.exit(main())
