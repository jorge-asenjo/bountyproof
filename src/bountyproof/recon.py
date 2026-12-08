"""`bountyproof recon`: deterministic recon, no agents and no tokens.

What it does, for each seed URL in scope:

1. fetches the page (in-scope redirects only), robots.txt, sitemap.xml and a few well-known and
   API-description paths;
2. fingerprints the stack from headers, cookies and body markers;
3. pulls the in-scope JavaScript bundles and mines them for routes, absolute URLs, source maps and
   secrets (masked, never used);
4. adds parameters from forms and query strings, and from gau (passive history) and katana (a live
   crawl, GET only, rate-limited, held to the seed's host) when they're installed;
5. optionally GETs the top endpoints once to record their status (risky-looking names skipped);
6. maps every endpoint and parameter to the class cards in ``reference/classes/_index.md``, ranks it,
   writes a first curl for it, and saves the result to ``notes/attack-surface.md`` (between markers, so
   the rest of the file stays the agents') and ``notes/recon-manifest.json``.

Every request goes through :class:`bountyproof.recon_http.Client`, which enforces the workspace scope.
Hosts found in the target's code are reported, never requested and never added to the scope.

The mining and secret patterns, the noise filters and the gau/katana steps are ported from
``engine/recon.py`` in Claude-BugHunter (https://github.com/elementalsouls/Claude-BugHunter, commit
9796bee), which carries this notice:

    MIT License

    Copyright (c) 2026 Sachin Sharma

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

Changed from theirs: every request goes through the workspace scope (theirs filtered results after
fetching), redirects are taken hop by hop only in scope, katana is held to the seed's host and carries
the UA tag, a SPA's catch-all page isn't taken for an endpoint, and the surface is mapped to this
repository's class cards (``reference/classes/_index.md``) instead of a fixed keyword table.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from bountyproof import __version__, recon_map, scope, versions
from bountyproof.assets import assets_root
from bountyproof.recon_http import Client, OutOfScope, Response

SCHEMA = "bountyproof.recon-manifest/1"
START = "<!-- bountyproof recon: start. Written by `bountyproof recon`; it rewrites only this block. -->"
END = "<!-- bountyproof recon: end -->"

WELL_KNOWN = (
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.well-known/openid-configuration",
)  # fmt: skip
API_DOCS = (
    "/openapi.json", "/swagger.json", "/api-docs", "/api-docs/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/api/openapi.json", "/swagger/v1/swagger.json",
)  # fmt: skip
STATIC_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|css|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|md|txt|scss|less)$", re.I
)
RISKY = re.compile(r"logout|signout|sign-out|delete|remove|destroy|unsubscribe|cancel|revoke|reset|disable|purge", re.I)
API_HINT = re.compile(
    r"/(?:api|rest|graphql|gql|v\d[\w.]*|internal|webhook|auth|oauth|token|sso|saml|login|signin|register|upload|"
    r"download|admin|proxy|fetch|gateway|session|export|import|search|query|users?|accounts?|orders?|invoices?|files?|"
    r"reports?|b2b|basket|cart|checkout|payment|wallet|redirect|profile)(?=/|$|\?)",
    re.I,
)
PARAM_NOISE = {
    "utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "gclid", "fbclid", "msclkid", "_", "v",
    "ver", "ts", "cb", "rnd", "cache", "version",
}  # fmt: skip

# Mining (quoted routes, absolute URLs, scripts, forms)
_QUOTED_PATH = re.compile(
    r"""(?:\.(get|post|put|patch|delete)\s*\(\s*)?["'`](?:\$\{[^}`"']{1,80}\})?"""
    r"""(/[A-Za-z0-9_$\-][A-Za-z0-9_\-./?=&%:{}$+,~]{0,180})["'`]""",
    re.I,
)
_REST_COLLECTION = re.compile(r"^/api(?:/v\d+)?/[A-Za-z][A-Za-z-]*s$")
_BODY_KEYS = re.compile(r"""\s*,\s*\{([^{}]{0,240})\}""")  # used with .match(text, pos): anchored there
_KEY = re.compile(r"""(?:^|,)\s*["']?([A-Za-z_]\w{0,40})["']?\s*:""")
_ABS_URL = re.compile(r"""(?:https?:)?//[^\s"'`<>()\\{}|^]{3,200}""")
_SCRIPT_SRC = re.compile(r"""<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']""", re.I)
_LINK_HREF = re.compile(r"""<(?:a|link)\b[^>]*?\bhref\s*=\s*["']([^"'#][^"']*)["']""", re.I)
_SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)")
_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_ATTR = re.compile(r"""\b(action|method|name)\s*=\s*["']([^"']*)["']""", re.I)
_INPUT = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_TEMPLATE = re.compile(r"\$\{[^}]*\}|:[A-Za-z_]\w*(?=/|$)")

# Secrets in client-side code. Values are masked before anything is stored and never used.
SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    (
        "Hard-coded credential",
        re.compile(
            r"""(?:api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password)"""
            r"""["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{12,})["']""",
            re.I,
        ),
    ),
]
_PLACEHOLDER = re.compile(r"example|your[_-]|xxxx|\.\.\.|<[^>]+>|process\.env|import\.meta|placeholder|changeme", re.I)


def mask(value: str) -> str:
    """Enough to recognise a secret, never enough to use it."""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def find_secrets(text: str, where: str) -> list[dict]:
    out, seen = [], set()
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            window = text[max(0, m.start() - 16) : m.end() + 16]
            if _PLACEHOLDER.search(value) or _PLACEHOLDER.search(window) or value in seen:
                continue
            seen.add(value)
            out.append({"type": label, "where": where, "masked": mask(value)})
    return out


# ------------------------------------------------------------------------------------------------
# The surface
# ------------------------------------------------------------------------------------------------


@dataclass
class Item:
    method: str
    url: str  # scheme://host[:port]/path, no query; {id} for templated segments
    params: dict[str, str] = field(default_factory=dict)  # name -> where (query | form | body)
    sources: list[str] = field(default_factory=list)
    status: int | None = None
    shell: bool = False  # answered with the SPA's page: a client-side route, not a server endpoint
    json: bool = False
    cards: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    score: int = 0
    priority: str = "LOW"
    id: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return self.method, self.url

    def add_source(self, src: str) -> None:
        if src not in self.sources:
            self.sources.append(src)


@dataclass
class Target:
    seed: str
    final_url: str = ""
    status: int = 0
    server: str = ""
    title: str = ""
    stack: dict[str, list[str]] = field(default_factory=dict)  # card -> signals
    scripts: int = 0
    note: str = ""


@dataclass
class Result:
    generated_at: str
    targets: list[Target] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)
    secrets: list[dict] = field(default_factory=list)
    out_of_scope: dict[str, str] = field(default_factory=dict)  # host -> where it was seen
    not_followed: list[str] = field(default_factory=list)
    tools: dict[str, str] = field(default_factory=dict)
    sent: int = 0
    refused: int = 0
    other_paths: int = 0
    ua: str = ""
    extra_headers: dict[str, str] = field(default_factory=dict)
    version_hints: list[versions.Hint] = field(default_factory=list)
    versions: dict = field(default_factory=dict)  # white-box: deployed version vs the clones' tags


def _normalise(url: str) -> tuple[str, dict[str, str]] | None:
    """URL → (scheme://host/path with {id} templates, query params). None for non-http."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    path = _TEMPLATE.sub("{id}", parts.path or "/")
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/")
    params = {k: "query" for k, _ in parse_qsl(parts.query, keep_blank_values=True) if k}
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, "", "")), params


class Recon:
    def __init__(self, client: Client, index: recon_map.Index, log=print, max_js: int = 30) -> None:  # noqa: ANN001
        self.client = client
        self.index = index
        self.log = log
        self.max_js = max_js
        self.items: dict[tuple[str, str], Item] = {}
        self.result = Result(generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        self.result.ua = client.user_agent
        self.result.extra_headers = dict(client.extra_headers)
        self._fetched: set[str] = set()
        self._shell: dict[str, str] = {}  # origin -> hash of the page a SPA serves for any unknown path

    def is_shell(self, resp: Response) -> bool:
        origin = f"{urlsplit(resp.url).scheme}://{urlsplit(resp.url).netloc}"
        shell = self._shell.get(origin)
        return bool(shell) and resp.status == 200 and _digest(resp.body) == shell

    def _learn_shell(self, origin: str) -> None:
        """GET one path that can't exist: if it answers 200 with a page, that page is the shell."""
        try:
            resp = self.client.get(f"{origin}/bountyproof-recon-{_digest(origin.encode())[:10]}-not-found")
        except OutOfScope:
            return
        if resp.status == 200 and resp.body:
            self._shell[origin] = _digest(resp.body)
            self.log(f"recon: {origin} answers 200 with the same page for unknown paths (a SPA shell)")

    # -- collection --------------------------------------------------------------------------------

    def add(self, url: str, source: str, method: str = "GET", params: dict[str, str] | None = None) -> None:
        norm = _normalise(url)
        if norm is None:
            return
        base, qp = norm
        if STATIC_EXT.search(urlsplit(base).path) and not qp:
            return
        reason = self.client.why_not(base)
        if reason:
            host = scope.canon_host(base)
            name = host.host or urlsplit(base).netloc[:80]
            if name and not name.startswith("."):
                self.result.out_of_scope.setdefault(name, source)
            return
        item = self.items.setdefault((method, base), Item(method, base))
        item.add_source(source)
        for k, where in {**qp, **(params or {})}.items():
            if k.lower() not in PARAM_NOISE and not k.lower().startswith("utm_"):
                item.params.setdefault(k, where)

    def _get(self, url: str) -> Response | None:
        try:
            resp, _, refused = self.client.follow(url)
        except OutOfScope as e:
            self.log(f"recon: not requested: {url} ({e})")
            return None
        if refused:
            self.result.not_followed.append(refused)
            self.log(f"recon: {refused}")
        return resp

    def seed(self, url: str) -> None:
        target = Target(seed=url)
        self.result.targets.append(target)
        reason = self.client.why_not(url)
        if reason:
            target.note = f"not requested: {reason}"
            self.log(f"recon: seed {url} skipped: {reason}")
            return
        resp = self._get(url)
        if resp is None:
            return
        target.final_url, target.status = resp.url, resp.status
        target.server = resp.header("server") or resp.header("x-powered-by")
        html = resp.text
        m = _TITLE.search(html)
        target.title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
        if resp.status == 0:
            target.note = resp.error
            self.log(f"recon: {url}: no answer ({resp.error})")
            return
        self.log(f"recon: {url} -> {resp.status} ({len(resp.body)} bytes, server={target.server or '?'})")
        origin = f"{urlsplit(resp.url).scheme}://{urlsplit(resp.url).netloc}"
        self.add(resp.url, "seed")
        self.result.version_hints += versions.hints(resp.headers, html, resp.url)
        self._learn_shell(origin)
        self._mine(html, resp.url, "html")
        self.result.secrets += find_secrets(html, resp.url)
        self._forms(html, resp.url)

        scripts = []
        for src in _SCRIPT_SRC.findall(html):
            js = urljoin(resp.url, src)
            if self.client.allowed(js):
                scripts.append(js)
            else:
                self.add(js, "script")
        urls = [resp.url, *scripts]
        cookies = [c.split("=", 1)[0].strip() for c in resp.all_headers("set-cookie")]
        stack = recon_map.cards_for_response(self.index, resp.headers, html, cookies, urls)

        for path in (*WELL_KNOWN, *API_DOCS):
            self._probe_known(origin, path)

        for js in scripts[: self.max_js]:
            if js in self._fetched:
                continue
            self._fetched.add(js)
            r = self._get(js)
            if r is None or r.status != 200:
                continue
            text = r.text
            self._mine(text, js, "js")
            self.result.secrets += find_secrets(text, js)
            for card, sigs in recon_map.cards_for_response(self.index, [], text, [], []).items():
                if card in _STACK_CARDS:
                    stack.setdefault(card, [])
                    stack[card] += [s for s in sigs if s not in stack[card]]
        target.scripts = len(scripts)
        target.stack = {k: v for k, v in stack.items() if k in _STACK_CARDS or k in ("cors", "cache-poison")}

    def probe_versions(self) -> None:
        """White-box only: ask each seed's origin the usual version endpoints, to compare with the clone."""
        origins = dict.fromkeys(
            f"{urlsplit(t.final_url).scheme}://{urlsplit(t.final_url).netloc}"
            for t in self.result.targets
            if t.final_url
        )
        for origin in origins:
            for path in versions.VERSION_PATHS:
                try:
                    resp = self.client.get(origin + path)
                except OutOfScope:
                    break
                if resp.status != 200 or not resp.body or self.is_shell(resp):
                    continue
                found = versions.hints(resp.headers, resp.text, resp.url, endpoint=True)
                self.result.version_hints += found
                if found:
                    self.add(resp.url, "version")

    def _probe_known(self, origin: str, path: str) -> None:
        url = origin + path
        try:
            resp = self.client.get(url)
        except OutOfScope:
            return
        if resp.status != 200 or not resp.body or self.is_shell(resp):
            return
        text = resp.text
        html = "html" in resp.header("content-type").lower()
        if html and path != "/api-docs":
            return  # robots, sitemaps, JSON descriptions and security.txt aren't HTML pages
        if path == "/robots.txt":
            for line in text.splitlines():
                key, _, value = line.partition(":")
                if key.strip().lower() in ("allow", "disallow") and value.strip() not in ("", "/"):
                    self.add(urljoin(origin + "/", value.strip().replace("*", "")), "robots.txt")
                elif key.strip().lower() == "sitemap":
                    self.add(value.strip(), "robots.txt")
        elif path == "/sitemap.xml":
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text)[:200]:
                self.add(loc, "sitemap.xml")
        elif path.endswith("openid-configuration") and text.lstrip().startswith("{"):
            self.add(url, "well-known")
            try:
                meta = json.loads(text)
            except ValueError:
                return
            for k, v in meta.items():
                if k.endswith("_endpoint") and isinstance(v, str):
                    self.add(v, "openid-configuration")
        elif path in API_DOCS:
            self.add(url, "api-docs")
            if text.lstrip().startswith("{"):
                self._openapi(text, origin, url)
        else:
            self.add(url, "well-known")

    def _openapi(self, text: str, origin: str, where: str) -> None:
        try:
            spec = json.loads(text)
        except ValueError:
            return
        paths = spec.get("paths") if isinstance(spec, dict) else None
        if not isinstance(paths, dict):
            return
        base = ""
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            base = urljoin(origin + "/", str(servers[0].get("url") or ""))
        elif isinstance(spec.get("basePath"), str):
            base = origin + spec["basePath"]
        base = (base or origin).rstrip("/")
        count = 0
        for p, ops in list(paths.items())[:300]:
            if not isinstance(ops, dict):
                continue
            for method, op in ops.items():
                if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(op, dict):
                    continue
                params = {}
                for prm in op.get("parameters") or []:
                    if isinstance(prm, dict) and prm.get("in") in ("query", "body", "formData") and prm.get("name"):
                        params[str(prm["name"])] = "query" if prm["in"] == "query" else "body"
                body = (
                    ((op.get("requestBody") or {}).get("content") or {})
                    if isinstance(op.get("requestBody"), dict)
                    else {}
                )
                for media in body.values() if isinstance(body, dict) else []:
                    props = ((media or {}).get("schema") or {}).get("properties") if isinstance(media, dict) else None
                    for name in (props or {}) if isinstance(props, dict) else []:
                        params[str(name)] = "body"
                # A path key is a path: "@other.host/x" or ".other.host/x" glued to the base would change the
                # host (Claude-BugHunter #259), so it always starts with a slash.
                path = p if p.startswith("/") else "/" + p
                self.add(base + re.sub(r"\{[^}]+\}", "{id}", path), "openapi", method.upper(), params)
                count += 1
        self.log(f"recon: {where}: API description with {count} operation(s)")

    def _mine(self, text: str, where: str, kind: str) -> None:
        for m in _QUOTED_PATH.finditer(text):
            path = m.group(2)
            if path.startswith("//") or not re.search(r"[A-Za-z]", path) or STATIC_EXT.search(path.split("?")[0]):
                continue
            if "/node_modules/" in path or len(path) < 2 or path.startswith(("/${", "/:")):
                continue  # a path that starts with a variable has an unknown prefix
            method = (m.group(1) or "GET").upper()
            body = _BODY_KEYS.match(text, m.end()) if method in ("POST", "PUT", "PATCH") else None
            fields = {k: "body" for k in _KEY.findall(body.group(1))} if body else {}
            self.add(urljoin(where, path), kind, method, fields)
        for m in _ABS_URL.finditer(text):
            raw = m.group(0).rstrip(".,;:)")
            url = raw if not raw.startswith("//") else urlsplit(where).scheme + ":" + raw
            if "://" not in url or "." not in url.split("://", 1)[1].split("/")[0] and "localhost" not in url:
                continue
            self.add(url, kind)
        for href in _LINK_HREF.findall(text) if kind == "html" else []:
            if not href.startswith(("javascript:", "mailto:", "tel:", "data:")):
                self.add(urljoin(where, href), kind)
        for sm in _SOURCE_MAP.findall(text):
            self.add(urljoin(where, sm), "sourcemap")

    def _forms(self, html: str, page: str) -> None:
        for attrs, inner in _FORM.findall(html):
            a = {k.lower(): v for k, v in _ATTR.findall(attrs)}
            method = (a.get("method") or "GET").upper()
            action = urljoin(page, a.get("action") or page)
            fields = {}
            for inp in _INPUT.findall(inner):
                name = dict((k.lower(), v) for k, v in _ATTR.findall(inp)).get("name")
                if name:
                    fields[name] = "form"
            self.add(action, "form", "POST" if method == "POST" else "GET", fields)

    def tools(self, seeds: list[str], use: bool = True, depth: int = 2, rate: float = 2.0) -> None:
        for name in ("gau", "katana"):
            path = shutil.which(name) if use else None
            if not use:
                self.result.tools[name] = "skipped (--no-tools)"
                continue
            if not path:
                self.result.tools[name] = "not installed"
                continue
            found = 0
            for seed in seeds:
                if not self.client.allowed(seed):
                    continue
                host = urlsplit(seed).hostname or ""
                if name == "gau":
                    cmd = [path, "--threads", "2", host]
                else:
                    cmd = [path, "-u", seed, "-silent", "-d", str(depth), "-jc", "-fs", "fqdn", "-dr",
                           "-rl", str(max(1, int(rate))), "-c", "2", "-timeout", "10", "-H",
                           f"User-Agent: {self.client.user_agent}"]  # fmt: skip
                    for k, v in self.client.extra_headers.items():
                        cmd += ["-H", f"{k}: {v}"]
                try:
                    out = subprocess.run(
                        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180
                    ).stdout
                except (OSError, subprocess.TimeoutExpired) as e:
                    self.log(f"recon: {name} failed on {host}: {e}")
                    continue
                for line in out.splitlines()[:20000]:
                    u = line.strip()
                    if u.startswith("http"):
                        before = len(self.items)
                        self.add(u, name)
                        found += len(self.items) > before
            self.result.tools[name] = f"used ({found} new endpoints)"

    def probe(self, limit: int) -> None:
        """One GET per top endpoint (no params, risky names skipped), to record its status."""
        done = 0
        for item in sorted(self.items.values(), key=lambda i: -i.score):
            if done >= limit:
                break
            if item.method != "GET" or "{id}" in item.url or RISKY.search(item.url) or item.status is not None:
                continue
            if self.client.sent >= self.client.budget - 5:
                break
            try:
                resp = self.client.get(item.url)
            except OutOfScope:
                continue
            item.status = resp.status
            item.shell = self.is_shell(resp)
            item.json = "json" in resp.header("content-type").lower()
            done += 1

    # -- mapping -----------------------------------------------------------------------------------

    def classify(self) -> None:
        for item in self.items.values():
            parts = urlsplit(item.url)
            cards = recon_map.cards_for_url(self.index, parts.path, parts.hostname or "", set(item.params))
            reasons = [f"path {parts.path}"] if cards else []
            for name in item.params:
                for card in recon_map.cards_for_param(self.index, name):
                    if card not in cards:
                        cards.append(card)
                        reasons.append(f"param {name}")
            api = bool(API_HINT.search(parts.path)) and not item.shell
            if _REST_COLLECTION.match(parts.path) and "idor" in self.index.cards and "idor" not in cards:
                cards.insert(0, "idor")
                reasons.insert(0, "REST collection: objects by id under it")
            if api and item.status in (401, 403) and "auth-bypass" not in cards:
                cards.append("auth-bypass")
                reasons.append(f"{item.status} without a session")
            if api and item.status == 200 and item.json:
                reasons.append("JSON without a session")
            if item.shell:
                reasons.append("answers with the app shell: a client-side route")
            item.cards, item.reasons = cards, reasons
            weights = sorted((recon_map.card_weight(c) for c in cards), reverse=True)
            score = sum(weights[:2])
            score += 1 if item.params else 0
            score += 1 if item.method != "GET" else 0
            score += 1 if api else 0
            score += 1 if any(s in ("openapi", "api-docs") for s in item.sources) else 0
            score += 1 if api and item.status == 200 and item.json else 0
            score -= 3 if item.shell or item.status in (0, 404, 410) else 0
            item.score = score
            item.priority = "LOW" if item.shell else "HIGH" if score >= 6 else "MEDIUM" if score >= 3 else "LOW"

    def surface(self) -> list[Item]:
        keep = [i for i in self.items.values() if i.cards or i.params or API_HINT.search(urlsplit(i.url).path)]
        self.result.other_paths = len(self.items) - len(keep)
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        keep.sort(key=lambda i: (order[i.priority], -i.score, i.url, i.method))
        for n, item in enumerate(keep, 1):
            item.id = f"S-{n:03d}"
        return keep


_STACK_CARDS = {
    "nextjs", "nodejs", "springboot", "laravel", "aspnet", "spa-api", "websocket", "grpc", "k8s", "cicd",
    "cloud-misconfig", "apk",
}  # fmt: skip


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def first_request(item: Item, ua: str, headers: dict[str, str]) -> str:
    """A ready GET for the item: read-only, with the UA tag and required headers the guard checks."""
    url = item.url.replace("{id}", "1")
    query = [f"{k}=1" for k, where in item.params.items() if where == "query"]
    if query:
        url += "?" + "&".join(query)
    parts = ["curl", "-sS", "-i", "-A", shlex.quote(ua)]
    for k, v in headers.items():
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    parts.append(shlex.quote(url))
    cmd = " ".join(parts)
    body = [k for k, where in item.params.items() if where != "query"]
    if item.method != "GET":
        cmd += f"   # {item.method} endpoint: this only reads it; fields: {', '.join(body) or 'none seen'}"
    return cmd


# ------------------------------------------------------------------------------------------------
# Output
# ------------------------------------------------------------------------------------------------


def manifest(res: Result, items: list[Item]) -> dict:
    return {
        "schema": SCHEMA,
        "generator": f"bountyproof {__version__}",
        "generated_at": res.generated_at,
        "requests": {"sent": res.sent, "refused": res.refused},
        "user_agent": res.ua,
        "tools": res.tools,
        "targets": [
            {
                "seed": t.seed,
                "final_url": t.final_url or None,
                "status": t.status,
                "server": t.server,
                "title": t.title,
                "scripts": t.scripts,
                "stack": [{"card": c, "signals": s} for c, s in t.stack.items()],
                "note": t.note,
            }
            for t in res.targets
        ],
        "surface": [
            {
                "id": i.id,
                "priority": i.priority,
                "score": i.score,
                "method": i.method,
                "url": i.url,
                "host": urlsplit(i.url).hostname or "",
                "params": [{"name": k, "in": v} for k, v in i.params.items()],
                "cards": i.cards,
                "reasons": i.reasons,
                "sources": i.sources,
                "status": i.status,
                "shell": i.shell,
                "first_request": first_request(i, res.ua, res.extra_headers),
            }
            for i in items
        ],
        "secrets": res.secrets,
        "out_of_scope_hosts": [{"host": h, "seen_in": w} for h, w in sorted(res.out_of_scope.items())],
        "redirects_not_followed": res.not_followed,
        "other_paths": res.other_paths,
        "versions": res.versions,
    }


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _status(i: Item) -> str:
    if i.status is None:
        return "-"
    return f"{i.status} (app shell)" if i.shell else str(i.status)


def markdown(res: Result, items: list[Item], max_rows: int = 80) -> str:
    lines = [START, "", f"## Deterministic recon ({res.generated_at[:16].replace('T', ' ')} UTC)", ""]
    seeds = ", ".join(f"`{t.seed}` → {t.status or t.note or 'no answer'}" for t in res.targets)
    lines.append(f"- **Seeds:** {seeds}")
    lines.append(
        f"- **Requests:** {res.sent} sent, all in scope, GET/HEAD only. Tools: "
        + ", ".join(f"{k} {v}" for k, v in res.tools.items())
    )
    stack: dict[str, list[str]] = {}
    for t in res.targets:
        for card, sigs in t.stack.items():
            stack.setdefault(card, [])
            stack[card] += [s for s in sigs if s not in stack[card]]
    if stack:
        lines.append(
            "- **Stack:** "
            + "; ".join(
                f"[{c}](../reference/classes/{c}.md) ({', '.join(f'`{s}`' for s in sigs[:3])})"
                for c, sigs in stack.items()
            )
        )
    lines += versions.markdown(res.versions)
    if res.secrets:
        lines.append("- **Secrets in client-side code** (masked; never use one, report the exposure if it pays):")
        for s in res.secrets[:15]:
            lines.append(f"  - {s['type']}: `{s['masked']}` in `{s['where']}`")
    if res.out_of_scope:
        hosts = sorted(res.out_of_scope)
        lines.append(
            "- **Hosts in the target's code that are not in scope** (not requested; never add them yourself): "
            + ", ".join(f"`{h}`" for h in hosts[:20])
            + (f" (+{len(hosts) - 20})" if len(hosts) > 20 else "")
        )
    for nf in res.not_followed[:10]:
        lines.append(f"- **Not followed:** {nf}")
    lines += ["", "### By card", "", "Load a card only for the items you test (`reference/classes/<card>.md`).", ""]
    by_card: dict[str, list[str]] = {}
    for i in items:
        for c in i.cards:
            by_card.setdefault(c, []).append(i.id)
    for card in sorted(by_card, key=lambda c: (-recon_map.card_weight(c), c)):
        ids = by_card[card]
        lines.append(
            f"- [{card}](../reference/classes/{card}.md): {', '.join(ids[:12])}{' …' if len(ids) > 12 else ''}"
        )
    if not by_card:
        lines.append("- No surface item matched a card signal.")
    lines += [
        "",
        "### Surface by priority",
        "",
        "| ID | Priority | Method | Endpoint | Params | Cards | Status | Source |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i in items[:max_rows]:
        lines.append(
            f"| {i.id} | {i.priority} | {i.method} | `{_cell(i.url)}` | {_cell(', '.join(i.params)) or '-'} | "
            f"{', '.join(i.cards) or '-'} | {_status(i)} | {', '.join(i.sources[:2])} |"
        )
    if len(items) > max_rows:
        lines.append(f"\n{len(items) - max_rows} more in `notes/recon-manifest.json`.")
    lines += ["", "### First requests (read-only; the guard checks them like any curl)", ""]
    for i in [i for i in items if i.priority != "LOW"][:25]:
        lines.append(f"- {i.id}: `{first_request(i, res.ua, res.extra_headers)}`")
    lines += [
        "",
        f"Full list, with every reason: `notes/recon-manifest.json` ({len(items)} items; "
        f"{res.other_paths} other paths with no signal left out).",
        "",
        END,
    ]
    return "\n".join(lines) + "\n"


def write(ws: Path, res: Result, items: list[Item]) -> tuple[Path, Path]:
    notes = ws / "notes"
    surface = notes / "attack-surface.md"
    block = markdown(res, items)
    old = surface.read_text(encoding="utf-8") if surface.is_file() else ""
    if START in old and END in old:
        new = old[: old.index(START)] + block + old[old.index(END) + len(END) :].lstrip("\n")
    elif not old.strip() or ("TO FILL IN PHASE 1" in old and len(old) < 1500):  # the template, untouched
        new = "# Attack Surface Map\n\n" + block + "\n## Judgement (Phase 1, by the agents)\n\nTO FILL IN PHASE 1\n"
    else:  # the agents' map came first: the recon goes on top, their text stays below it
        head, _, rest = old.partition("\n")
        new = head + "\n\n" + block + "\n" + rest.lstrip("\n") if head.startswith("# ") else block + "\n" + old
    _atomic(surface, new)
    mf = notes / "recon-manifest.json"
    _atomic(mf, json.dumps(manifest(res, items), indent=2, ensure_ascii=False) + "\n")
    return surface, mf


def _atomic(path: Path, text: str) -> None:
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", newline="\n", dir=path.parent, delete=False, suffix=".tmp"
    ) as fh:
        fh.write(text)
        tmp = Path(fh.name)
    tmp.replace(path)


def index_file(ws: Path) -> Path:
    local = ws / "reference" / "classes" / "_index.md"
    return local if local.is_file() else assets_root() / "reference" / "classes" / "_index.md"


def default_seeds(ws: Path) -> list[str]:
    """https://<host>/ for every exact host in inScope (wildcards and ranges need a seed by hand)."""
    data = scope.load(ws / "notes" / "scope.json")
    seeds = []
    for rule in data.get("inScope") or []:
        c = scope.canon_rule(rule, "in")
        if c.rule and c.rule.kind == "host":
            seeds.append(f"https://{c.rule.value}/")
    return seeds


def run(
    ws: Path,
    seeds: list[str],
    *,
    rate: float = 2.0,
    budget: int = 400,
    max_js: int = 30,
    probe: int = 60,
    use_tools: bool = True,
    depth: int = 2,
    log=print,  # noqa: ANN001
    client: Client | None = None,
) -> tuple[Result, list[Item], Path, Path]:
    client = client or Client(ws, rate=rate, budget=budget, tool="bountyproof recon")
    rec = Recon(client, recon_map.parse(index_file(ws)), log=log, max_js=max_js)
    for s in seeds:
        rec.seed(s)
    if versions.clones(ws):
        rec.probe_versions()
    rec.tools(seeds, use=use_tools, depth=depth, rate=rate)
    rec.classify()
    if probe:
        rec.probe(probe)
        rec.classify()
    items = rec.surface()
    rec.result.versions = versions.check(ws, rec.result.version_hints)
    rec.result.sent = client.sent
    rec.result.refused = len(client.refused)
    rec.result.items = items
    surface, mf = write(ws, rec.result, items)
    return rec.result, items, surface, mf
