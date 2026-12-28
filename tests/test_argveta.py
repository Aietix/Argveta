import contextlib
import io
import json
import logging
import os
import tempfile
import unittest
from unittest import mock

import requests

import argveta
from argveta import (Crawler, QuotaExceeded, RequestFailed, AuthError, Scope,
                     VTClient, build_url, normalize_host)


# Keep test output clean; main() installs its own handler when it runs.
logging.getLogger("argveta").handlers[:] = [logging.NullHandler()]
logging.getLogger("argveta").propagate = False


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeSession:
    """Maps URL -> response, or URL -> list of responses consumed in order."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append(url)
        route = self.routes.get(url, FakeResponse(200, {"data": []}))
        if isinstance(route, list):
            route = route.pop(0)
        if isinstance(route, Exception):
            raise route
        return route


def page(hosts, next_url=None):
    payload = {"data": [{"id": h, "type": "domain"} for h in hosts]}
    if next_url:
        payload["links"] = {"next": next_url}
    return FakeResponse(200, payload)


def error(status, code):
    return FakeResponse(status, {"error": {"code": code, "message": ""}})


def make_client(routes, **kw):
    session = FakeSession(routes)
    sleeps = []
    client = VTClient("key", delay=kw.pop("delay", 0), session=session, sleep=sleeps.append, **kw)
    return client, session, sleeps


class NormalizeHostTest(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(normalize_host("Example.COM"), "example.com")
        self.assertEqual(normalize_host("https://api.example.com:8443/x"), "api.example.com")
        self.assertEqual(normalize_host("*.example.com"), "example.com")
        self.assertEqual(normalize_host("example.com."), "example.com")
        self.assertEqual(normalize_host("_dmarc.example.com"), "_dmarc.example.com")

    def test_invalid(self):
        for bad in ["", "localhost", "exa mple.com", "-bad-.com..", "a..b.com"]:
            self.assertIsNone(normalize_host(bad), bad)


class ScopeTest(unittest.TestCase):
    def test_exact_and_wildcard(self):
        scope = Scope(["blog.example.com", "*.corp.example.com"])
        self.assertTrue(scope.excluded("blog.example.com"))
        self.assertFalse(scope.excluded("x.blog.example.com"))
        self.assertTrue(scope.excluded("a.b.corp.example.com"))
        self.assertFalse(scope.excluded("corp.example.com"))
        self.assertFalse(scope.excluded("api.example.com"))


class ClientTest(unittest.TestCase):
    def test_retries_rate_limit_then_succeeds(self):
        url = build_url("example.com")
        client, session, sleeps = make_client(
            {url: [error(429, "TooManyRequestsError"), page(["a.example.com"])]})
        data = client.get(url)
        self.assertEqual(data["data"][0]["id"], "a.example.com")
        self.assertEqual(len(session.calls), 2)
        self.assertTrue(sleeps)  # backed off before retrying

    def test_quota_exceeded_is_not_retried(self):
        url = build_url("example.com")
        client, session, _ = make_client({url: error(429, "QuotaExceededError")})
        with self.assertRaises(QuotaExceeded):
            client.get(url)
        self.assertEqual(len(session.calls), 1)

    def test_auth_error(self):
        url = build_url("example.com")
        client, _, _ = make_client({url: error(401, "WrongCredentialsError")})
        with self.assertRaises(AuthError):
            client.get(url)

    def test_gives_up_after_retries(self):
        url = build_url("example.com")
        client, session, _ = make_client({url: FakeResponse(503)}, max_retries=2)
        with self.assertRaises(RequestFailed):
            client.get(url)
        self.assertEqual(len(session.calls), 3)

    def test_network_error_retried(self):
        url = build_url("example.com")
        client, _, _ = make_client({url: [requests.ConnectionError(), page([])]})
        self.assertEqual(client.get(url), {"data": []})

    def test_404_is_empty(self):
        url = build_url("example.com")
        client, _, _ = make_client({url: error(404, "NotFoundError")})
        self.assertEqual(client.get(url), {"data": []})

    def test_throttle_spaces_requests(self):
        now = [0.0]
        sleeps = []

        def sleep(s):
            sleeps.append(s)
            now[0] += s

        client = VTClient("key", delay=15, session=FakeSession(), sleep=sleep, clock=lambda: now[0])
        client.get("u1")
        now[0] += 4
        client.get("u2")
        self.assertEqual(sleeps, [11])


class CrawlerTest(unittest.TestCase):
    def test_recurses_and_dedupes(self):
        client, session, _ = make_client({
            build_url("example.com"): page(["a.example.com", "b.example.com", "evil.com"]),
            build_url("a.example.com"): page(["x.a.example.com", "b.example.com"]),
        })
        found = []
        crawler = Crawler(client, on_found=found.append)
        crawler.add_root("example.com")
        self.assertEqual(crawler.run(), "complete")
        self.assertEqual(found, ["a.example.com", "b.example.com", "x.a.example.com"])
        # Each domain queried exactly once.
        self.assertEqual(len(session.calls), len(set(session.calls)))

    def test_long_pagination_does_not_recurse(self):
        pages = 3000  # would blow Python's recursion limit in the old version
        routes = {}
        for i in range(pages):
            url = build_url("example.com") if i == 0 else f"page{i}"
            nxt = f"page{i + 1}" if i + 1 < pages else None
            routes[url] = page([f"h{i}.example.com"], nxt)
        client, _, _ = make_client(routes)
        crawler = Crawler(client, max_depth=0)
        crawler.add_root("example.com")
        self.assertEqual(crawler.run(), "complete")
        self.assertEqual(len(crawler.found), pages)

    def test_max_depth_zero_only_queries_roots(self):
        client, session, _ = make_client({build_url("example.com"): page(["a.example.com"])})
        crawler = Crawler(client, max_depth=0)
        crawler.add_root("example.com")
        crawler.run()
        self.assertEqual(session.calls, [build_url("example.com")])

    def test_exclusions_not_output_or_recursed(self):
        client, session, _ = make_client({
            build_url("example.com"): page(["blog.example.com", "api.example.com"]),
        })
        crawler = Crawler(client, scope=Scope(["blog.example.com"]))
        crawler.add_root("example.com")
        crawler.run()
        self.assertEqual(crawler.results(), ["api.example.com"])
        self.assertNotIn(build_url("blog.example.com"), session.calls)

    def test_budget(self):
        client, _, _ = make_client({build_url("example.com"): page(["a.example.com", "b.example.com"])})
        crawler = Crawler(client, max_requests=1)
        crawler.add_root("example.com")
        self.assertEqual(crawler.run(), "budget")
        self.assertEqual(len(crawler.queue), 2)

    def test_quota_then_resume_from_state(self):
        routes = {
            build_url("example.com"): page(["a.example.com"]),
            build_url("a.example.com"): error(429, "QuotaExceededError"),
        }
        client, _, _ = make_client(routes)
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            crawler = Crawler(client, state_path=state)
            crawler.add_root("example.com")
            self.assertEqual(crawler.run(), "quota")
            crawler.save_state(state)
            with open(state) as f:
                self.assertEqual(json.load(f)["queue"][0][1], "a.example.com")

            # Next day: quota is back.
            client2, session2, _ = make_client({build_url("a.example.com"): page(["x.a.example.com"])})
            resumed = Crawler(client2)
            resumed.load_state(state)
            resumed.add_root("example.com")  # already known: must not be re-queried
            self.assertEqual(resumed.run(), "complete")
            self.assertNotIn(build_url("example.com"), session2.calls)
            self.assertEqual(session2.calls[0], build_url("a.example.com"))
            self.assertEqual(resumed.results(), ["a.example.com", "x.a.example.com"])

    def test_failed_items_retried_on_resume(self):
        client, _, _ = make_client({build_url("example.com"): FakeResponse(500)}, max_retries=0)
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            crawler = Crawler(client)
            crawler.add_root("example.com")
            self.assertEqual(crawler.run(), "complete")
            self.assertEqual(len(crawler.failed), 1)
            crawler.save_state(state)

            resumed = Crawler(make_client({})[0])
            resumed.load_state(state)
            self.assertEqual(len(resumed.queue), 1)


class ResumeTest(unittest.TestCase):
    """Stopping and resuming must not lose hosts or ignore changed options."""

    ROUTES = {
        build_url("example.com"): page(["a.example.com", "b.example.com"], "page2"),
        "page2": page(["c.example.com"]),
        build_url("a.example.com"): page(["x.a.example.com"]),
    }

    def resume(self, old, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            old.save_state(state)
            client, session, _ = make_client(self.ROUTES)
            crawler = Crawler(client, **kw)
            crawler.load_state(state)
        crawler.add_root("example.com")
        return crawler, session

    def test_output_failure_keeps_rest_of_page(self):
        def broken(host):
            raise BrokenPipeError

        crawler = Crawler(make_client(self.ROUTES)[0], on_found=broken)
        crawler.add_root("example.com")
        with self.assertRaises(BrokenPipeError):
            crawler.run()
        resumed, _ = self.resume(crawler)
        self.assertEqual(resumed.run(), "complete")
        self.assertEqual(resumed.results(),
                         ["a.example.com", "b.example.com", "c.example.com", "x.a.example.com"])

    def test_new_exclusion_applies_to_queue(self):
        crawler = Crawler(make_client(self.ROUTES)[0], max_requests=1)
        crawler.add_root("example.com")
        crawler.run()
        resumed, session = self.resume(crawler, scope=Scope(["a.example.com"]))
        self.assertEqual(resumed.run(), "complete")
        self.assertNotIn(build_url("a.example.com"), session.calls)
        self.assertEqual(resumed.results(), ["b.example.com", "c.example.com"])

    def test_higher_max_depth_continues(self):
        crawler = Crawler(make_client(self.ROUTES)[0], max_depth=0)
        crawler.add_root("example.com")
        self.assertEqual(crawler.run(), "complete")
        self.assertEqual(crawler.pending(), 0)
        resumed, session = self.resume(crawler)
        self.assertEqual(resumed.run(), "complete")
        self.assertIn("x.a.example.com", resumed.results())
        self.assertNotIn(build_url("example.com"), session.calls)

    def test_overlapping_roots_reported_and_queried_once(self):
        for roots in (["example.com", "a.example.com"], ["a.example.com", "example.com"]):
            client, session, _ = make_client(self.ROUTES)
            crawler = Crawler(client)
            for root in roots:
                crawler.add_root(root)
            crawler.run()
            self.assertIn("a.example.com", crawler.results())
            self.assertEqual(session.calls.count(build_url("a.example.com")), 1)

    def test_budget_counts_retries(self):
        client, session, _ = make_client({build_url("example.com"): FakeResponse(503)})
        crawler = Crawler(client, max_requests=2)
        crawler.add_root("example.com")
        self.assertEqual(crawler.run(), "budget")
        self.assertEqual(len(session.calls), 2)
        self.assertEqual(crawler.pending(), 1)


class MainTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.out = os.path.join(self.tmp, "out.txt")
        env = mock.patch.dict(os.environ, {"VT_API_KEY": "key"})
        env.start()
        self.addCleanup(env.stop)

    def run_main(self, routes, *args, stdout=None):
        """Run main() against fake routes. Returns (exit code, stdout, stderr)."""
        stdout, stderr = stdout or io.StringIO(), io.StringIO()
        client = make_client(routes)[0]
        with mock.patch.object(argveta, "VTClient", return_value=client), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = argveta.main([*args, "-f", "txt"])
        return code, stdout.getvalue(), stderr.getvalue()

    def read_out(self):
        with open(self.out) as f:
            return f.read()

    def test_end_to_end_writes_file_and_stdout(self):
        routes = {build_url("example.com"): page(["a.example.com"])}
        code, stdout, _ = self.run_main(routes, "example.com", "-o", self.out, "-silent")
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "a.example.com\n")
        self.assertEqual(self.read_out(), "a.example.com\n")

    def test_failed_run_keeps_existing_output(self):
        for response, expected in ((error(401, "WrongCredentialsError"), 1),
                                   (FakeResponse(503), 1),
                                   (error(429, "QuotaExceededError"), 3)):
            with open(self.out, "w") as f:
                f.write("old.example.com\n")
            code, _, _ = self.run_main({build_url("example.com"): response}, "example.com", "-o", self.out)
            self.assertEqual(code, expected)
            self.assertEqual(self.read_out(), "old.example.com\n")

    def test_closed_pipe_still_saves_results(self):
        class ClosedPipe(io.StringIO):
            def write(self, s):
                raise BrokenPipeError

        routes = {build_url("example.com"): page(["a.example.com", "b.example.com"])}
        code, _, _ = self.run_main(routes, "example.com", "-o", self.out, stdout=ClosedPipe())
        self.assertEqual(code, 3)
        self.assertEqual(self.read_out(), "a.example.com\nb.example.com\n")

    def test_state_for_other_root_is_rejected(self):
        state = os.path.join(self.tmp, "s.json")
        self.run_main({}, "example.com", "-o", self.out, "--state", state)
        code, _, stderr = self.run_main({}, "other.com", "-o", self.out, "--state", state)
        self.assertEqual(code, 2)
        self.assertIn("example.com", stderr)
        # Adding a root is allowed.
        code, _, _ = self.run_main({}, "example.com", "other.com", "-o", self.out, "--state", state)
        self.assertEqual(code, 0)

    def test_bad_paths_fail_before_any_request(self):
        missing = os.path.join(self.tmp, "missing", "file")
        corrupt = os.path.join(self.tmp, "corrupt.json")
        with open(corrupt, "w") as f:
            f.write("{")
        for args in (["-o", missing], ["-o", self.tmp], ["-o", self.out, "-l", missing],
                     ["-o", self.out, "-x", missing], ["-o", self.out, "--state", corrupt]):
            code, _, stderr = self.run_main({}, "example.com", *args)
            self.assertEqual(code, 2, args)
            self.assertNotIn("API requests", stderr)


if __name__ == "__main__":
    unittest.main()
