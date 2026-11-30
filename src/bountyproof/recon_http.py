"""The HTTP client for `bountyproof recon` and `bountyproof evidence`, with the scope enforced inside.

The scope-guard hook sees the commands an agent types, not the connections a Python process opens,
so this client applies the workspace scope itself, on every request and every redirect hop:

- only http(s) URLs whose host the scope classifies IN_SCOPE (outOfScope always wins); a host the
  guard can't read exactly (Unicode, a variable, a glob...) is refused, as the hook refuses it;
- the scope file must be valid, active and, with ``requireConfirm``, confirmed by the human;
- every request carries the program's UA tag and required headers from ``notes/scope.json``;
- GET and HEAD only, unless the caller allows more and ``confirmStateChanging`` is off;
- redirects are never followed automatically: the caller gets the 3xx, and ``follow`` takes the next
  hop only when it passes the same check;
- a fixed rate limit and a request budget, so it can't turn into a scanner;
- every request sent is appended to ``notes/egress-log.jsonl``, as the hook does.

The no-redirect handler and the hop-by-hop walk follow ``engine/recon.py`` in Claude-BugHunter
(https://github.com/elementalsouls/Claude-BugHunter, commit 9796bee, MIT License, Copyright (c) 2026
Sachin Sharma; the full notice is in ``recon.py``), rewritten for this workspace's scope.
"""

from __future__ import annotations

import gzip
import json
import re
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

from bountyproof import scope

READ_METHODS = frozenset({"GET", "HEAD"})
MAX_BODY = 2 * 1024 * 1024
MAX_REDIRECTS = 5
BROWSER_UA = "Mozilla/5.0 (compatible; bountyproof)"


class OutOfScope(RuntimeError):
    """The request was refused before anything was sent."""


@dataclass
class Response:
    url: str
    method: str
    status: int  # 0 = no answer (network error, timeout)
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    error: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: int = 0

    def header(self, name: str) -> str:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), "")

    def all_headers(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self) -> str:
        charset = "utf-8"
        m = re.search(r"charset=([\w.-]+)", self.header("content-type"), re.I)
        if m:
            charset = m.group(1)
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def location(self) -> str:
        return self.header("location")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


def _header_pairs(required: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in required:
        name, sep, value = str(item).partition(":")
        if not sep or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", name.strip()):
            raise scope.ScopeError(
                f"requiredHeaders entry {item!r} isn't 'Name: value', so it can't be sent as a header. Fix it."
            )
        out[name.strip()] = value.strip()
    return out


class Client:
    """Scope-checked HTTP for one workspace."""

    def __init__(
        self,
        workspace: Path,
        *,
        rate: float = 2.0,
        budget: int = 400,
        timeout: float = 15.0,
        methods: frozenset[str] = READ_METHODS,
        tool: str = "bountyproof",
        log: bool = True,
        sleep=time.sleep,  # noqa: ANN001
        clock=time.monotonic,  # noqa: ANN001
    ) -> None:
        self.workspace = workspace
        data = scope.load(workspace / "notes" / "scope.json")
        compiled = scope.compile_scope(data)
        if compiled.errors:
            raise scope.ScopeError(
                "notes/scope.json can't be enforced as written, so nothing is sent: " + "; ".join(compiled.errors[:5])
            )
        if not compiled.active:
            raise scope.ScopeError("notes/scope.json has no inScope entries yet: fill the scope first (Phase 0).")
        if data.get("requireConfirm") is True and not scope.is_confirmed(data):
            raise scope.ScopeError(
                "The scope isn't confirmed for the current notes/scope.json: the human runs `bountyproof scope "
                "confirm` in their own terminal first."
            )
        self.compiled = compiled
        self.ua_tag = str(data.get("uaTag") or "").strip()
        self.extra_headers = _header_pairs(list(data.get("requiredHeaders") or []))
        self.state_changing_ok = data.get("confirmStateChanging") is not True
        self.methods = frozenset(m.upper() for m in methods)
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.budget = budget
        self.timeout = timeout
        self.tool = tool
        self.sent = 0
        self.refused: list[tuple[str, str]] = []
        self._log = log
        self._sleep = sleep
        self._clock = clock
        self._last = None
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))

    # -- scope -------------------------------------------------------------------------------------

    @property
    def user_agent(self) -> str:
        return f"{BROWSER_UA} {self.ua_tag}".strip()

    def why_not(self, url: str) -> str | None:
        """None if ``url`` may be requested, else the reason it may not."""
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            return f"only http(s) URLs are fetched, not {parts.scheme or 'a URL without a scheme'}"
        host = scope.canon_host(url)
        if host.problem or not host.host:
            return f"can't tell which host this goes to: {host.problem or 'no host'}"
        cls = scope.classify(host.host, self.compiled)
        if cls != "IN_SCOPE":
            label = {
                "OOS": "is OUT OF SCOPE (outOfScope)",
                "OOS_UNLISTED": "is unlisted under a denyUnlisted domain",
                "ALLOWED": "is a helper host, not the target",
                "UNKNOWN": "is not in notes/scope.json",
            }[cls]
            return f"{host.host} {label}"
        return None

    def allowed(self, url: str) -> bool:
        return self.why_not(url) is None

    # -- requests ----------------------------------------------------------------------------------

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
    ) -> Response:
        """Send one request (no redirects followed). Raises OutOfScope before sending anything refused."""
        method = method.upper()
        reason = self.why_not(url)
        if reason is None and method not in self.methods:
            reason = f"{method} isn't allowed here (read-only: {', '.join(sorted(self.methods))})"
        if reason is None and method not in READ_METHODS and not self.state_changing_ok:
            reason = (
                f"{method} changes state and notes/scope.json has confirmStateChanging: send it with curl so the "
                "scope guard asks the human"
            )
        if reason is None and self.sent >= self.budget:
            reason = f"request budget of {self.budget} used up"
        if reason:
            self.refused.append((url, reason))
            raise OutOfScope(reason)

        hdrs = {"User-Agent": self.user_agent, "Accept-Encoding": "gzip, deflate", "Accept": "*/*"}
        for k, v in (headers or {}).items():
            if k.lower() == "user-agent":
                v = v if self.ua_tag.lower() in v.lower() else f"{v} {self.ua_tag}".strip()
            hdrs[k] = v
        hdrs.update(self.extra_headers)

        self._throttle()
        self.sent += 1
        start = self._clock()
        # spaces, quotes and angle brackets are sent percent-encoded, as a browser would
        url = quote(url, safe=":/?#[]@!$&'()*+,;=%~")
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        resp = Response(url=url, method=method, status=0, request_headers=hdrs)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                resp.status = r.status
                resp.headers = list(r.headers.items())
                resp.body, resp.truncated = _read(r, method)
        except urllib.error.HTTPError as e:
            resp.status = e.code
            resp.headers = list((e.headers or {}).items())
            try:
                resp.body, resp.truncated = _read(e, method)
            except Exception:  # noqa: BLE001 - a body we can't read is just empty
                resp.body = b""
        except Exception as e:  # noqa: BLE001 - network errors become status 0
            resp.error = f"{type(e).__name__}: {e}"[:200]
        resp.elapsed_ms = int((self._clock() - start) * 1000)
        resp.body = _decode(resp.body, resp.header("content-encoding"))
        self._egress(method, url, resp.status)
        return resp

    def get(self, url: str, **kw) -> Response:  # noqa: ANN003
        return self.request("GET", url, **kw)

    def follow(self, url: str, *, max_hops: int = MAX_REDIRECTS, **kw) -> tuple[Response, list[str], str | None]:
        """GET, then take each redirect hop only while it stays in scope.

        Returns the last response, the URLs visited and, if a hop was refused, why (the refused hop is
        never requested)."""
        visited = [url]
        resp = self.get(url, **kw)
        for _ in range(max_hops):
            if not (300 <= resp.status < 400 and resp.location):
                break
            nxt = urljoin(resp.url, resp.location)
            reason = self.why_not(nxt)
            if reason:
                self.refused.append((nxt, reason))
                return resp, visited, f"redirect to {nxt} not followed: {reason}"
            visited.append(nxt)
            resp = self.get(nxt, **kw)
        return resp, visited, None

    def _throttle(self) -> None:
        if self._last is not None and self.interval:
            wait = self.interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()

    def _egress(self, method: str, url: str, status: int) -> None:
        if not self._log:
            return
        log_file = self.workspace / "notes" / "egress-log.jsonl"
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "tool": self.tool,
            "decision": "allow",
            "method": method,
            "url": _redact_url(url),
            "status": status,
        }
        try:
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError:
            pass


def _read(r, method: str) -> tuple[bytes, bool]:  # noqa: ANN001
    if method == "HEAD":
        return b"", False
    body = r.read(MAX_BODY + 1)
    return body[:MAX_BODY], len(body) > MAX_BODY


def _decode(body: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(body)
        if "deflate" in enc:
            try:
                return zlib.decompress(body)
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS)
    except (OSError, EOFError, zlib.error):
        return body
    return body


_SECRET_PARAM = re.compile(r"([?&][^=&#]*(?:token|key|secret|pass|code|session|auth|sig)[^=&#]*=)[^&#]+", re.I)


def _redact_url(url: str) -> str:
    return _SECRET_PARAM.sub(r"\1[REDACTED]", url)
