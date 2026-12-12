import contextlib
import email.message
import http.client
import io
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import patch
import urllib.error

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/ci'))
import github_api  # noqa: E402


def quietly(function, *arguments, **keywords):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*arguments, **keywords)


def http_error(code, body='', headers=None):
    message = email.message.Message()
    for key, value in (headers or {}).items():
        message[key] = value
    return urllib.error.HTTPError('https://api.github.com/x', code, 'error', message, io.BytesIO(body.encode()))


class ResponseStub:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return io.BytesIO(self.body.encode())

    def __exit__(self, *arguments):
        return False


class RetryTests(unittest.TestCase):
    def call(self, outcomes):
        outcomes = iter(outcomes)
        pauses = []

        def urlopen(request, timeout):
            outcome = next(outcomes)
            if isinstance(outcome, BaseException):
                raise outcome
            return ResponseStub(outcome)

        api = github_api.github('o/r', 't', 'https://api.github.com', pause=pauses.append)
        with patch.object(github_api.urllib.request, 'urlopen', urlopen):
            result = quietly(api, 'GET', 'repos/{repo}/x')
        return result, pauses

    def test_transient_failures_are_retried(self):
        result, pauses = self.call([
            http_error(502), urllib.error.URLError('reset'), http_error(429, headers={'Retry-After': '7'}),
            http_error(403, 'API rate limit exceeded'), '{"ok": true}'])
        self.assertEqual(result, {'ok': True})
        self.assertEqual(pauses[2], 7.0, 'Retry-After must be honoured')
        self.assertEqual(len(pauses), 4)

    def test_a_garbled_or_cut_off_response_is_retried(self):
        result, pauses = self.call([
            ValueError('Expecting value: line 1 column 1 (char 0)'),
            http.client.IncompleteRead(b'{"o'),
            '{"ok": true}'])
        self.assertEqual((result, len(pauses)), ({'ok': True}, 2))

    def test_a_failed_tls_or_socket_read_is_retried(self):
        result, pauses = self.call([ssl.SSLError('record layer failure'), OSError('reset'), '{"ok": true}'])
        self.assertEqual((result, len(pauses)), ({'ok': True}, 2))

    def test_an_empty_accepted_response_is_an_empty_result(self):
        result, pauses = self.call([''])
        self.assertEqual((result, pauses), ({}, []))

    def test_retries_stop_at_the_callers_deadline(self):
        outcomes = iter([http_error(502) for _ in range(6)])
        pauses = []
        clock = iter([0, 100, 190, 300])

        def urlopen(request, timeout):
            raise next(outcomes)

        api = github_api.github('o/r', 't', 'https://api.github.com', pause=pauses.append, deadline=200,
                             clock=lambda: next(clock))
        with patch.object(github_api.urllib.request, 'urlopen', urlopen), self.assertRaises(SystemExit):
            quietly(api, 'GET', 'repos/{repo}/x')
        self.assertLess(len(pauses), 5, 'a retry that would end past the deadline must not start')

    def test_a_cut_off_error_body_or_odd_retry_after_is_still_retried(self):
        class Broken(io.BytesIO):
            def read(self, *a):
                raise http.client.IncompleteRead(b'')
        broken = urllib.error.HTTPError('https://api.github.com/x', 502, 'error', email.message.Message(), Broken())
        odd = http_error(503, headers={'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT'})
        result, pauses = self.call([broken, odd, '{"ok": true}'])
        self.assertEqual((result, len(pauses)), ({'ok': True}, 2))

    def test_a_retry_after_longer_than_the_deadline_allows_is_not_slept(self):
        outcomes = iter([http_error(429, headers={'Retry-After': '3600'})])
        pauses = []

        def urlopen(request, timeout):
            raise next(outcomes)

        api = github_api.github('o/r', 't', 'https://api.github.com', pause=pauses.append, deadline=100, clock=lambda: 0)
        with patch.object(github_api.urllib.request, 'urlopen', urlopen), self.assertRaises(SystemExit):
            quietly(api, 'GET', 'repos/{repo}/x')
        self.assertEqual(pauses, [])

    def test_a_permission_error_fails_at_once(self):
        with self.assertRaises(github_api.GitHubError) as raised:
            self.call([http_error(403, 'Resource not accessible by integration')])
        self.assertFalse(raised.exception.transient, 'a refused call will not succeed later')

    def test_retries_that_run_out_say_github_may_answer_later(self):
        for outcomes in ([http_error(503) for _ in range(6)], [urllib.error.URLError('reset') for _ in range(6)],
                         [http_error(429) for _ in range(6)]):
            with self.assertRaises(github_api.GitHubError) as raised:
                self.call(outcomes)
            self.assertTrue(raised.exception.transient, outcomes[0])

    def test_a_call_sent_once_is_not_replayed_after_a_failure(self):
        outcomes = iter([http_error(502), '{"ok": true}'])
        sent = []

        def urlopen(request, timeout):
            sent.append(request.get_method())
            outcome = next(outcomes)
            if isinstance(outcome, BaseException):
                raise outcome
            return ResponseStub(outcome)

        api = github_api.github('o/r', 't', 'https://api.github.com', pause=lambda seconds: None)
        with patch.object(github_api.urllib.request, 'urlopen', urlopen), self.assertRaises(github_api.GitHubError) as raised:
            quietly(api, 'POST', 'repos/{repo}/x', replay=False)
        self.assertEqual(sent, ['POST'])
        self.assertTrue(raised.exception.transient)

    def test_retries_run_out(self):
        with self.assertRaises(SystemExit):
            self.call([http_error(503) for _ in range(6)])


if __name__ == '__main__':
    unittest.main()
