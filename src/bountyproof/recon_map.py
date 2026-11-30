"""Surface → class cards, read from ``reference/classes/_index.md``.

The index is the one source of truth: its tables map signals (a parameter name, a path, a header, a
body marker) to the card an agent should open. This module parses those tables into matchers, so a
card or a signal added to the index reaches the recon without touching code.

Each signal in backticks becomes one matcher, by its shape:

- ``Name: value``        a response header (or cookie) whose value contains ``value``
- ``/path``, ``/x/*``    a path, matched on segment boundaries (``/admin`` hits ``/api/admin/users``)
- ``.ext``, ``*.js.map`` a path suffix
- ``host.`` / ``*.dom``  a host prefix or a host glob
- ``a=b``, ``?a=``       a parameter name
- ``Header-Name``        a response header or cookie with that name
- anything else          parameters: the exact name; paths: a segment; markers: a substring

Signals that need a human (``{id}``, ``field[$ne]=``, a JSON fragment, a port number) are skipped.
A match is a reason to open the card, never a finding.
"""

from __future__ import annotations

import fnmatch
import functools
import re
from dataclasses import dataclass, field
from pathlib import Path

SECTIONS = {
    "stack fingerprints": "marker",
    "parameters and body fields": "param",
    "paths and endpoints": "path",
    "headers and response markers": "marker",
}

# Cards that matter most when they hit: the classes that pay most often (session 04 severities).
HIGH = {
    "idor", "auth-bypass", "ssrf", "sqli", "rce", "lfi", "ssti", "business-logic", "race-condition",
    "file-upload", "oauth", "saml", "jwt-crypto", "ato", "deserialization", "source-leak",
    "fintech-graphql", "cloud-misconfig", "k8s", "cicd", "subdomain-takeover",
}  # fmt: skip
MEDIUM = {
    "xss", "graphql", "api-misconfig", "csrf", "cors", "mfa-bypass", "forgot-password", "session",
    "cache-poison", "http-smuggling", "host-header", "nosqli", "llm-ai", "spa-api", "websocket", "grpc",
}  # fmt: skip

_TICK = re.compile(r"`([^`]+)`")
_LINK = re.compile(r"\[([a-z0-9-]+)\]\(([a-z0-9-]+)\.md\)")
_HEADER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+$|^(?:Age|Via|Server|Vary|Upgrade|Location)$")
_TLDS = {"com", "net", "org", "io", "app", "dev", "cloud"}
_WORD = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


@dataclass(frozen=True)
class Signal:
    kind: str  # header | path | suffix | hostpre | hostglob | param | headername | segment | marker
    text: str
    value: str = ""


@dataclass
class Index:
    params: list[tuple[Signal, str]] = field(default_factory=list)
    paths: list[tuple[Signal, str]] = field(default_factory=list)
    markers: list[tuple[Signal, str]] = field(default_factory=list)
    cards: set[str] = field(default_factory=set)


def _signal(token: str, table: str) -> Signal | None:
    t = token.strip()
    if not t or any(ch in t for ch in '{}[]$"') and not t.startswith("$"):
        return None
    if re.fullmatch(r"[0-9]+", t):
        return None  # a port number: the recon doesn't scan ports
    if ": " in t:
        name, _, value = t.partition(": ")
        return Signal("header", t, value.strip().lower()) if _HEADER_NAME.match(name) else None
    if t.startswith("?"):
        return Signal("param", t, t[1:].split("=")[0].lower())
    if "=" in t and not t.startswith("/") and not t.startswith(";"):
        name = t.split("=")[0]
        return Signal("param", t, name.lower()) if _WORD.match(name) else None
    if t.startswith("*.") and t.rsplit(".", 1)[-1].lower() in _TLDS:
        return Signal("hostglob", t, t.lower())
    if t.startswith("/") or t.startswith(";"):
        return Signal("path", t, t.lower())
    if t.startswith("."):
        return Signal("suffix", t, t.lower())
    if t.endswith(".") and re.fullmatch(r"[A-Za-z0-9*_-]+", t[:-1]):
        return Signal("hostpre", t, t.lower())
    if "*" in t and "." in t and "/" not in t:
        return Signal("suffix", t, t.lower())
    if t.startswith("$") and _WORD.match(t[1:]):
        return Signal("segment", t, t.lower())
    if table == "param":
        if _HEADER_NAME.match(t) and t.lower().startswith("x-"):
            return Signal("headername", t, t.lower())
        return Signal("param", t, t.lower()) if re.fullmatch(r"[A-Za-z0-9_*-]+", t) else None
    if _HEADER_NAME.match(t):
        return Signal("headername", t, t.lower())
    if table == "path":
        return Signal("segment", t, t.lower()) if _WORD.match(t) else None
    return Signal("marker", t, t.lower()) if len(t) >= 4 else None


@functools.lru_cache(maxsize=8)
def _parse_cached(text: str) -> Index:
    idx = Index()
    table = None
    for line in text.splitlines():
        if line.startswith("### "):
            table = SECTIONS.get(line[4:].strip().lower())
            continue
        if line.startswith("## "):
            table = None
            continue
        if not table or not line.startswith("|") or line.startswith("|---") or "Signal" in line.split("|")[1]:
            continue
        cells = line.strip().strip("|").split("|")
        if len(cells) < 2:
            continue
        cards = [m.group(2) for m in _LINK.finditer(cells[-1])]
        for card in cards:
            idx.cards.add(card)
            for token in _TICK.findall("|".join(cells[:-1])):
                sig = _signal(token, table)
                if sig is None:
                    continue
                target = {"param": idx.params, "path": idx.paths, "marker": idx.markers}[table]
                target.append((sig, card))
    return idx


def parse(index_file: Path) -> Index:
    return _parse_cached(index_file.read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------------------------
# Matching
# ------------------------------------------------------------------------------------------------


@functools.lru_cache(maxsize=1024)
def _path_re(pattern: str) -> re.Pattern[str]:
    body = re.escape(pattern.rstrip("/")).replace(r"\*", "[^?#]*")
    tail = r"(?=$|[/.;?#])" if pattern[-1:].isalnum() else ""
    return re.compile(body + tail, re.I)


def _path_hit(sig: Signal, path: str, host: str, params: set[str]) -> bool:
    p = path.lower()
    if sig.kind == "path":
        if sig.value.endswith("/") and len(sig.value) > 1:
            return sig.value in p + ("/" if not p.endswith("/") else "")
        return bool(_path_re(sig.value).search(p))
    if sig.kind == "suffix":
        return fnmatch.fnmatchcase(p, sig.value if sig.value.startswith("*") else "*" + sig.value)
    if sig.kind == "hostpre":
        return fnmatch.fnmatchcase(host, sig.value + "*") or fnmatch.fnmatchcase(host, "*." + sig.value + "*")
    if sig.kind == "hostglob":
        return fnmatch.fnmatchcase(host, sig.value)
    if sig.kind == "param":
        return sig.value in params
    if sig.kind == "segment":
        segs = {s for s in re.split(r"[/;.]", p) if s}
        return sig.value in segs or sig.value in params
    return False


def _param_hit(sig: Signal, name: str) -> bool:
    n = name.lower()
    if sig.kind in ("param", "headername"):
        return fnmatch.fnmatchcase(n, sig.value) if "*" in sig.value else n == sig.value
    return False


def cards_for_param(index: Index, name: str) -> list[str]:
    return _uniq(card for sig, card in index.params if _param_hit(sig, name))


def cards_for_url(index: Index, path: str, host: str = "", params: set[str] | None = None) -> list[str]:
    ps = {p.lower() for p in (params or set())}
    hits = [card for sig, card in index.paths if _path_hit(sig, path, host.lower(), ps)]
    hits += [card for sig, card in index.markers if sig.kind in ("path", "suffix") and _path_hit(sig, path, host, ps)]
    if has_id_segment(path) and "idor" in index.cards:
        hits.insert(0, "idor")
    return _uniq(hits)


def cards_for_response(
    index: Index, headers: list[tuple[str, str]], body: str, cookies: list[str], urls: list[str]
) -> dict[str, list[str]]:
    """Stack and marker cards from one response: card → the signals that hit (for the rationale)."""
    hdr_lines = [f"{k.lower()}: {v.lower()}" for k, v in headers]
    hdr_names = {k.lower() for k, _ in headers}
    cookie_names = {c.lower() for c in cookies}
    low_body = body.lower()
    low_urls = [u.lower() for u in urls]
    found: dict[str, list[str]] = {}
    for sig, card in index.markers:
        hit = False
        if sig.kind == "header":
            name, _, value = sig.text.lower().partition(": ")
            hit = any(line.startswith(name + ":") and value in line[len(name) + 1 :] for line in hdr_lines)
        elif sig.kind == "headername":
            hit = sig.value in hdr_names or sig.value in cookie_names
        elif sig.kind in ("path", "suffix"):
            hit = any(_path_hit(sig, _path_of(u), "", set()) for u in low_urls) or (
                sig.kind == "path" and len(sig.value) >= 5 and sig.value in low_body
            )
        elif sig.kind == "hostglob":
            hit = any(fnmatch.fnmatchcase(_host_of(u), sig.value) for u in low_urls)
        elif sig.kind == "param":
            hit = any(f"{sig.value}=" in u for u in low_urls)
        elif sig.kind == "marker":
            hit = (
                sig.value in cookie_names
                or any(sig.value in line for line in hdr_lines)
                or (_distinct(sig.value) and sig.value in low_body)
            )
        if hit:
            found.setdefault(card, [])
            if sig.text not in found[card]:
                found[card].append(sig.text)
    return found


def _distinct(marker: str) -> bool:
    """Long or odd enough that finding it in a page body means something (not "origin" or "token")."""
    return len(marker) >= 8 or (len(marker) >= 5 and not marker.isalpha())


_ID_SEGMENT = re.compile(
    r"^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})$", re.I
)


def has_id_segment(path: str) -> bool:
    """A numeric, UUID or object-id segment in the path: the index's `{id}` in a path."""
    return any(s == "{id}" or _ID_SEGMENT.match(s) for s in path.split("/") if s)


def _path_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    slash = rest.find("/")
    return rest[slash:].split("?")[0].split("#")[0] if slash >= 0 else "/"


def _host_of(url: str) -> str:
    return url.split("://", 1)[-1].split("/")[0].split("?")[0].split(":")[0]


def _uniq(items) -> list[str]:  # noqa: ANN001
    out: list[str] = []
    for i in items:
        if i not in out:
            out.append(i)
    return out


def card_weight(card: str) -> int:
    return 3 if card in HIGH else 2 if card in MEDIUM else 1
