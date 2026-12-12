"""A GitHub REST and GraphQL caller for CI scripts that outlasts GitHub's
transient failures: server errors, rate limits, dropped connections and
cut-off responses."""
import http.client
import json
import sys
import time
import urllib.error
import urllib.request

TRANSIENT_STATUSES = frozenset({500, 502, 503, 504})


class GitHubError(SystemExit):
    """A GitHub call that failed for good. It ends a script like any
    SystemExit, and a caller that can recover catches it. `transient` says
    GitHub was unreachable, overloaded or rate limiting rather than refusing
    the call, so it may answer later."""

    def __init__(self, message, transient=False):
        super().__init__(message)
        self.transient = transient


def github(repository, token, base, attempts=6, pause=time.sleep, deadline=None, clock=time.monotonic):
    """A GitHub REST and GraphQL caller that retries server errors, rate
    limits and dropped connections, and never starts a retry that would end
    past `deadline`, so its caller still has time to act on the failure.

    A call made with `replay=False` is sent once: a request GitHub may have
    acted on before the connection failed must not be sent again blindly."""
    def api(method, path, body=None, replay=True):
        url = f'{base}/{path.lstrip("/")}'.replace('{repo}', repository)
        tries = attempts if replay else 1
        for attempt in range(tries):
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
                    # A cancellation is accepted with an empty body.
                    text = response.read()
                    return json.loads(text) if text.strip() else {}
            except urllib.error.HTTPError as error:
                try:
                    detail = error.read().decode(errors='replace')
                except (OSError, http.client.HTTPException):
                    detail = ''
                finally:
                    error.close()
                limited = error.code == 429 or (error.code == 403 and (
                    error.headers.get('X-RateLimit-Remaining') == '0' or 'rate limit' in detail.lower()))
                transient = limited or error.code in TRANSIENT_STATUSES
                if not transient or attempt == tries - 1:
                    raise GitHubError(f'{method} {path} failed: {error.code} {detail}', transient=transient)
                try:
                    wait = float(error.headers.get('Retry-After') or 0) or 2 ** attempt * 5
                except ValueError:
                    wait = 2 ** attempt * 5
                failure = f'{error.code}'
            # URLError, socket timeouts, TLS and connection errors are all
            # OSErrors; a cut-off body is an HTTPException, a garbled one a
            # ValueError.
            except (OSError, http.client.HTTPException, ValueError) as error:
                if attempt == tries - 1:
                    raise GitHubError(f'{method} {path} failed: {error}', transient=True)
                wait = 2 ** attempt * 5
                failure = str(error)
            if deadline is not None and clock() + wait + 30 > deadline:
                raise GitHubError(f'{method} {path} failed: {failure}, and no time is left to retry', transient=True)
            print(f'{method} {path}: retrying in {wait:.0f}s', file=sys.stderr)
            pause(wait)
        raise AssertionError('unreachable')
    return api
