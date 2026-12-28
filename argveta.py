#!/usr/bin/env python3
"""Argveta - recursively discover subdomains using the VirusTotal API.

For each domain, Argveta asks VirusTotal for known subdomains, then asks again
for each subdomain it finds, walking the whole tree. Everything is passive:
the only host contacted is virustotal.com.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import json
import logging
import os
import re
import sys
import time
from collections import deque
from typing import Callable, Deque, Iterable, List, Optional, Set

import requests

__version__ = "2.0.0"

API_URL = "https://www.virustotal.com/api/v3/domains/{domain}/relationships/subdomains?limit={limit}"
PAGE_LIMIT = 40          # largest page size VirusTotal allows
DEFAULT_DELAY = 15.0     # free tier: 4 requests per minute
MAX_BACKOFF = 300.0
STATE_VERSION = 1

EXIT_OK = 0
EXIT_ERROR = 1           # bad API key, failed queries or unwritable files
EXIT_USAGE = 2
EXIT_STOPPED_EARLY = 3   # quota, --max-requests or closed output pipe
EXIT_INTERRUPTED = 130

logger = logging.getLogger("argveta")

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+[a-z0-9-]{{2,63}}$")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def normalize_host(value: str) -> Optional[str]:
    """Return a lowercase bare hostname, or None if `value` isn't one.

    Accepts things people paste from scope pages: URLs, ports, wildcards,
    trailing dots.
    """
    host = value.strip().lower()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    while host.startswith("*."):
        host = host[2:]
    host = host.lstrip(".")
    return host if _HOST_RE.match(host) else None


def build_url(domain: str) -> str:
    return API_URL.format(domain=domain, limit=PAGE_LIMIT)


def read_lines(source) -> List[str]:
    """Read non-empty, non-comment lines from a path, '-' (stdin) or a file object."""
    if source == "-":
        lines = sys.stdin.read().splitlines()
    elif isinstance(source, str):
        with open(source) as f:
            lines = f.read().splitlines()
    else:
        lines = source.read().splitlines()
    out = []
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


class Scope:
    """Out-of-scope rules.

    `host.example.com`    excludes exactly that host.
    `*.host.example.com`  excludes everything below that host (not the host itself).
    """

    def __init__(self, rules: Iterable[str] = ()):
        self.exact: Set[str] = set()
        self.wildcard: Set[str] = set()
        for rule in rules:
            rule = rule.strip().lower()
            host = normalize_host(rule)
            if not host:
                logger.warning("Ignoring invalid exclusion rule: %s", rule)
            elif rule.startswith("*.") or rule.startswith("."):
                self.wildcard.add(host)
            else:
                self.exact.add(host)

    def excluded(self, host: str) -> bool:
        if host in self.exact:
            return True
        parts = host.split(".")
        return any(".".join(parts[i:]) in self.wildcard for i in range(1, len(parts)))


# --------------------------------------------------------------------------- #
# VirusTotal client
# --------------------------------------------------------------------------- #

class ArgvetaError(Exception):
    pass


class AuthError(ArgvetaError):
    """API key missing, invalid or not allowed to use this endpoint."""


class QuotaExceeded(ArgvetaError):
    """Daily/monthly quota is used up; retrying today is pointless."""


class BudgetReached(ArgvetaError):
    """The caller's request limit is used up."""


class RequestFailed(ArgvetaError):
    """Request still failing after all retries."""


def _error_code(response) -> str:
    try:
        return response.json().get("error", {}).get("code", "") or ""
    except (ValueError, AttributeError):
        return ""


class VTClient:
    """Rate-limited VirusTotal client with retries.

    Every request (including retries and pagination) goes through one
    throttle, so requests never start less than `delay` seconds apart.
    """

    def __init__(
        self,
        api_key: str,
        delay: float = DEFAULT_DELAY,
        max_retries: int = 5,
        timeout: float = 30.0,
        session=None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.delay = max(0.0, delay)
        self.max_retries = max_retries
        self.timeout = timeout
        self.session = session or requests.Session()
        self.headers = {"x-apikey": api_key, "User-Agent": f"argveta/{__version__}"}
        self.sleep = sleep
        self.clock = clock
        self.requests_made = 0
        self._last_request: Optional[float] = None

    def _throttle(self) -> None:
        if self._last_request is not None:
            wait = self.delay - (self.clock() - self._last_request)
            if wait > 0:
                self.sleep(wait)
        self._last_request = self.clock()

    def _backoff(self, attempt: int) -> float:
        # 15s, 30s, 60s, 120s, 240s with the default delay. VT's per-minute
        # window resets within 60s, so a couple of retries is usually enough.
        return min(max(self.delay, 5.0) * 2 ** (attempt - 1), MAX_BACKOFF)

    def get(self, url: str, max_requests: Optional[int] = None) -> dict:
        """Fetch `url`. Raises BudgetReached rather than let `requests_made`
        (which includes retries) go over `max_requests`."""
        last_error = "unknown error"
        for attempt in range(self.max_retries + 1):
            if max_requests is not None and self.requests_made >= max_requests:
                raise BudgetReached(f"{max_requests} requests used")
            if attempt:
                wait = self._backoff(attempt)
                logger.warning("%s - retry %d/%d in %.0fs", last_error, attempt, self.max_retries, wait)
                self.sleep(wait)

            self._throttle()
            self.requests_made += 1
            logger.debug("GET %s", url)
            try:
                response = self.session.get(url, headers=self.headers, timeout=self.timeout)
            except requests.RequestException as e:
                last_error = f"Network error: {e.__class__.__name__}"
                continue

            status = response.status_code
            if status == 200:
                try:
                    return response.json()
                except ValueError:
                    last_error = "Invalid JSON in response"
                    continue
            if status == 401:
                raise AuthError("API key is invalid or expired. Check VT_API_KEY.")
            if status == 404:
                return {"data": []}  # VT has never seen this domain
            code = _error_code(response)
            if status == 429:
                if code == "QuotaExceededError":
                    raise QuotaExceeded("VirusTotal quota exhausted.")
                last_error = "Rate limited (429)"
                continue
            if status >= 500:
                last_error = f"Server error ({status})"
                continue
            if status == 403:
                raise AuthError(f"Access denied (403 {code}). Your API key may not have access to this endpoint.")
            raise RequestFailed(f"HTTP {status} {code}".strip())

        raise RequestFailed(last_error)


# --------------------------------------------------------------------------- #
# Crawler
# --------------------------------------------------------------------------- #

class Crawler:
    """Breadth-first walk of the subdomain tree.

    Queue items are [root, domain, page_url, depth]. `page_url` is None for a
    domain's first page and the VT cursor URL for later pages. The item at the
    head of the queue is only removed once its response has been processed,
    so an interrupt or quota error never loses work. Items below `max_depth`
    are set aside in `deferred`, so a resume with a higher limit picks them up.
    """

    def __init__(
        self,
        client: VTClient,
        scope: Optional[Scope] = None,
        max_depth: Optional[int] = None,
        max_requests: Optional[int] = None,
        on_found: Optional[Callable[[str], None]] = None,
        state_path: Optional[str] = None,
        save_interval: float = 5.0,
    ):
        self.client = client
        self.scope = scope or Scope()
        self.max_depth = max_depth
        self.max_requests = max_requests
        self.on_found = on_found or (lambda host: None)
        self.state_path = state_path
        self.save_interval = save_interval

        self.roots: Set[str] = set()
        self.found: Set[str] = set()
        self.queue: Deque[list] = deque()
        self.failed: List[list] = []
        self.deferred: List[list] = []
        self._last_save = 0.0

    # -- setup --------------------------------------------------------------

    def add_root(self, root: str) -> None:
        if root in self.roots:
            return  # already crawled or queued (e.g. from a resumed state)
        self.roots.add(root)
        self.queue.append([root, root, None, 0])

    # -- main loop ----------------------------------------------------------

    def run(self) -> str:
        """Crawl until done. Returns 'complete', 'quota' or 'budget'."""
        while self.queue:
            root, domain, page_url, depth = self.queue[0]
            # Checked here, not when queueing, so that a resumed queue follows
            # the current -x and -d options.
            if self.scope.excluded(domain):
                self.queue.popleft()
                continue
            if self._too_deep(depth):
                self.deferred.append(self.queue.popleft())
                continue

            try:
                data = self.client.get(page_url or build_url(domain), self.max_requests)
            except BudgetReached:
                return "budget"
            except QuotaExceeded:
                return "quota"
            except RequestFailed as e:
                logger.error("Giving up on %s for now: %s (retried on next resume)", domain, e)
                self.failed.append(self.queue.popleft())
                self._maybe_save()
                continue

            new_hosts = self._extract(data, root)
            next_url = (data.get("links") or {}).get("next")

            # Record the whole page before removing its queue item or calling
            # on_found, so stopping at any point here loses nothing.
            for host in new_hosts:
                if host not in self.roots:  # roots have their own queue item
                    self.queue.append([root, host, None, depth + 1])
                self.found.add(host)
            if next_url:
                # Finish this domain's pages before moving on.
                self.queue[0] = [root, domain, next_url, depth]
            else:
                self.queue.popleft()
            self._maybe_save()
            for host in new_hosts:
                self.on_found(host)

        return "complete"

    def _too_deep(self, depth: int) -> bool:
        return self.max_depth is not None and depth > self.max_depth

    def pending(self) -> int:
        """Queries left to make under the current scope and depth limit."""
        return len(self.failed) + sum(
            1 for _, domain, _, depth in self.queue
            if not self.scope.excluded(domain) and not self._too_deep(depth))

    def _extract(self, data: dict, root: str) -> List[str]:
        new = []
        suffix = "." + root
        for entry in data.get("data") or []:
            host = normalize_host(str(entry.get("id", ""))) if isinstance(entry, dict) else None
            if not host or not host.endswith(suffix):
                continue
            if host in self.found or host in new:
                continue
            if self.scope.excluded(host):
                logger.debug("Out of scope, skipping: %s", host)
                continue
            new.append(host)
        return new

    def results(self) -> List[str]:
        # Re-apply scope so exclusions added on resume also hit old results.
        return sorted(h for h in self.found if not self.scope.excluded(h))

    # -- state --------------------------------------------------------------

    def _maybe_save(self) -> None:
        if self.state_path and time.monotonic() - self._last_save >= self.save_interval:
            try:
                self.save_state(self.state_path)
            except OSError as e:
                logger.error("Could not save state: %s", e)
                self._last_save = time.monotonic()

    def save_state(self, path: str) -> None:
        state = {
            "version": STATE_VERSION,
            "roots": sorted(self.roots),
            "found": sorted(self.found),
            "queue": list(self.queue),
            "failed": self.failed,
            "deferred": self.deferred,
        }
        tmp = f"{path}.tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, path)  # atomic: a crash never leaves a half-written state
        self._last_save = time.monotonic()

    def load_state(self, path: str) -> None:
        try:
            with open(path) as f:
                state = json.load(f)
            if state.get("version") != STATE_VERSION:
                raise ArgvetaError(f"Unsupported state file version in {path}")
            roots, found = set(state["roots"]), set(state["found"])
            # Failed items get another chance; deferred ones are re-checked
            # against the current depth limit.
            queue = deque(state["queue"] + state.get("failed", []) + state.get("deferred", []))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise ArgvetaError(f"Cannot read state file {path}: {e!r}") from e
        self.roots, self.found, self.queue = roots, found, queue
        self.failed, self.deferred = [], []


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def check_writable(path: str) -> None:
    """Raise ArgvetaError if `path` clearly can't be written."""
    parent = os.path.dirname(path) or "."
    if os.path.isdir(path):
        raise ArgvetaError(f"Cannot write {path}: is a directory")
    if not os.path.isdir(parent):
        raise ArgvetaError(f"Cannot write {path}: no such directory {parent}")
    if not os.access(path if os.path.exists(path) else parent, os.W_OK):
        raise ArgvetaError(f"Cannot write {path}: permission denied")


def write_results(path: str, fmt: str, hosts: List[str]) -> None:
    if fmt == "json":
        with open(path, "w") as f:
            json.dump(hosts, f, indent=4)
    elif fmt == "csv":
        with open(path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Subdomain"])
            writer.writerows([h] for h in hosts)
    else:
        with open(path, "w") as f:
            f.write("\n".join(hosts) + ("\n" if hosts else ""))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="argveta",
        description="Recursively discover subdomains using the VirusTotal API. "
                    "Subdomains go to stdout, logs to stderr.",
    )
    parser.add_argument("domains", nargs="*", help="Root domain(s). Also read from -l or stdin.")
    parser.add_argument("-l", "--list", metavar="FILE", help="File with root domains, one per line ('-' for stdin)")
    parser.add_argument("-x", "--exclude", metavar="FILE",
                        help="Out-of-scope hosts, one per line. 'host' excludes that host, "
                             "'*.host' excludes everything below it. Excluded hosts are "
                             "not output and not recursed into.")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="Output file (default: <domain>.<format>, or subdomains.<format> "
                             "for multiple roots)")
    parser.add_argument("-f", "--format", choices=["csv", "json", "txt"], default="csv",
                        help="Output file format (default: csv)")
    parser.add_argument("-s", "--sleep", type=float, default=DEFAULT_DELAY, metavar="SECONDS",
                        help=f"Minimum delay between API requests (default: {DEFAULT_DELAY:g}, "
                             "matching the free tier's 4 requests/minute)")
    parser.add_argument("-d", "--max-depth", type=int, metavar="N",
                        help="Recurse at most N levels below each root (0 = only query the roots). "
                             "Default: unlimited")
    parser.add_argument("-m", "--max-requests", type=int, metavar="N",
                        help="Stop after N API requests (useful to budget the daily quota)")
    parser.add_argument("--state", metavar="FILE",
                        help="Save progress to FILE and resume from it if it exists. Lets you "
                             "continue after Ctrl+C or when the daily quota runs out.")
    parser.add_argument("--retries", type=int, default=5, help="Retries per request (default: 5)")
    parser.add_argument("-silent", "--silent", action="store_true", help="Only print subdomains (errors still shown)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args(argv)


def collect_roots(args) -> List[str]:
    raw = list(args.domains)
    if args.list:
        raw += read_lines(args.list)
    if not raw and not sys.stdin.isatty():
        raw += read_lines(sys.stdin)

    roots: List[str] = []
    for value in raw:
        host = normalize_host(value)
        if not host:
            logger.warning("Ignoring invalid domain: %s", value)
        elif host not in roots:
            roots.append(host)
    return roots


def setup_logging(args) -> None:
    level = logging.DEBUG if args.verbose else logging.ERROR if args.silent else logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.handlers[:] = [handler]
    logger.setLevel(level)
    logger.propagate = False


def main(argv=None) -> int:
    args = parse_args(argv)
    setup_logging(args)

    try:
        return run(args)
    except ArgvetaError as e:
        logger.error("%s", e)
    except (OSError, UnicodeDecodeError) as e:
        logger.error("Cannot read input: %s", e)
    return EXIT_USAGE


def run(args) -> int:
    roots = collect_roots(args)
    if not roots:
        raise ArgvetaError("No valid domains given. Pass them as arguments, with -l, or on stdin.")

    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        raise ArgvetaError("No API key found. Please set the VT_API_KEY environment variable.")

    scope = Scope(read_lines(args.exclude)) if args.exclude else Scope()
    for root in list(roots):
        if scope.excluded(root):
            logger.warning("Root %s is excluded by %s, skipping", root, args.exclude)
            roots.remove(root)
    if not roots:
        raise ArgvetaError("All roots are excluded.")

    output = args.output or (f"{roots[0]}.{args.format}" if len(roots) == 1 else f"subdomains.{args.format}")
    check_writable(output)
    if args.state:
        check_writable(args.state)

    def emit(host: str) -> None:
        print(host, flush=True)

    client = VTClient(api_key, delay=args.sleep, max_retries=args.retries)
    crawler = Crawler(client, scope, max_depth=args.max_depth, max_requests=args.max_requests,
                      on_found=emit, state_path=args.state)

    if args.state and os.path.exists(args.state):
        crawler.load_state(args.state)
        # Adding roots to a state is fine; dropping some would mix their
        # subdomains into this run's output.
        other = sorted(r for r in crawler.roots.difference(roots) if not scope.excluded(r))
        if other:
            raise ArgvetaError(f"State file {args.state} also covers {', '.join(other)}. "
                               "Include those domains or use another state file.")
        logger.info("Resumed from %s: %d subdomains known, %d queries pending",
                    args.state, len(crawler.found), crawler.pending())
    for root in roots:
        crawler.add_root(root)

    logger.info("Starting subdomain discovery for: %s", ", ".join(roots))
    logger.info("Output file: %s", output)

    status, code = "interrupted", EXIT_OK
    try:
        status = crawler.run()
        if status != "complete":
            code = EXIT_STOPPED_EARLY
        elif crawler.failed:
            code = EXIT_ERROR
    except AuthError as e:
        logger.error("%s", e)
        status, code = "error", EXIT_ERROR
    except KeyboardInterrupt:
        logger.warning("Interrupted.")
        code = EXIT_INTERRUPTED
    except BrokenPipeError:
        # The reader (e.g. `head`) is gone. Point stdout at devnull so Python
        # doesn't fail again when it flushes on exit.
        status, code = "output pipe closed", EXIT_STOPPED_EARLY
        with contextlib.suppress(OSError, ValueError):
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
    finally:
        saved = _save_all(crawler, args, output, complete=status == "complete" and not crawler.failed)

    if not saved:
        code = code or EXIT_ERROR
    logger.info("%d API requests this run", client.requests_made)
    if status != "complete":
        reason = {
            "quota": "VirusTotal quota exhausted",
            "budget": f"--max-requests {args.max_requests} reached",
        }.get(status, status)
        if args.state:
            logger.warning("Stopped early (%s). %d queries pending, run again with --state %s to continue.",
                           reason, crawler.pending(), args.state)
        else:
            logger.warning("Stopped early (%s). %d queries pending. Use --state FILE to be able to resume.",
                           reason, crawler.pending())
    elif crawler.failed:
        logger.warning("%d queries failed and were skipped%s.", len(crawler.failed),
                       f"; run again with --state {args.state} to retry them" if args.state else "")
    return code


def _save_all(crawler: Crawler, args, output: str, complete: bool) -> bool:
    """Save state and results independently. Returns False if either failed."""
    ok = True
    if args.state:
        try:
            crawler.save_state(args.state)
        except OSError as e:
            logger.error("Could not save state: %s", e)
            ok = False
    results = crawler.results()
    if not results and not complete:
        logger.warning("Nothing found before stopping; %s not written.", output)
        return ok
    try:
        write_results(output, args.format, results)
        logger.info("%d subdomains saved to %s", len(results), output)
    except OSError as e:
        logger.error("Could not write results: %s", e)
        ok = False
    return ok


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()
