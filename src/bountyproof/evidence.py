"""`bountyproof evidence`: evidence written by code, not by an agent.

``evidence get`` sends ONE scope-checked request (the recon client: in-scope hosts only, the program's
UA tag and headers, no redirects followed, GET/HEAD unless ``confirmStateChanging`` is off) and saves
the real exchange to ``notes/evidence/<ID>-<NN>.md``:

- request and response with session cookies, tokens, secrets and personal data masked;
- a SHA-256 of the raw response body and of the saved file, recorded in ``notes/evidence/index.jsonl``;
- a corroboration tag computed on the raw response: each ``--expect`` text found or not, each
  ``--absent`` text absent or not, and, for the classes where a fact is proof (``lfi``, ``sqli``,
  ``open-redirect``, ``xss``), the class check. ``confirmed`` | ``failed`` | ``n/a``. The tag is
  evidence for the judge, never a verdict: an XSS check means "reflected unencoded", not "it ran".

``evidence verify`` checks what the case file and the reports cite: every cited file exists, was
captured by ``evidence get``, hasn't been edited since, and its tag isn't ``failed``. It writes
``notes/evidence/VERIFY.md`` for the judge, who can read files but not run commands.

The capture, the masking and the class checks are ported from ``engine/verifier.py`` in
Claude-BugHunter (https://github.com/elementalsouls/Claude-BugHunter, commit 9796bee, PR #228), which
carries this notice:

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

Changed from theirs: there, one read-only GET replay of a finding's own request; here, the request
the validator makes (any method the program allows without asking), the expected observation checked
as well as the class fact, card numbers and JSON secrets masked too, and a hash per file so
``verify`` can tell a captured file from an edited or hand-written one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from bountyproof import recon
from bountyproof.recon_http import Client, OutOfScope, Response

ID_RE = re.compile(r"^[A-Za-z]{1,8}-\d{1,5}$")
CITE_RE = re.compile(r"evidence/([A-Za-z]{1,8}-\d{1,5}-\d{2,3})(?:\.md)?")
MAX_EXCERPT = 6000
CLASSES = ("lfi", "sqli", "open-redirect", "xss")
ALL_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
MARK = "<!-- bountyproof-evidence "

# --- masking ------------------------------------------------------------------------------------

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-csrf-token",
    "x-xsrf-token", "x-amz-security-token",
}  # fmt: skip
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_JSON_SECRET = re.compile(
    r"""(["'](?:[A-Za-z_]*token|password|passwd|secret|[A-Za-z_]*session[A-Za-z_]*|api[_-]?key|authorization|"""
    r"""totp[A-Za-z_]*|otp)["']\s*:\s*["'])([^"']{4,})(["'])""",
    re.I,
)
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def redact(text: str) -> str:
    """Secrets, tokens, emails and card numbers masked; enough left to recognise them."""
    for _, pattern in recon.SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(0).replace(m.group(1), recon.mask(m.group(1))) if m.groups()
                           else recon.mask(m.group(0)), text)  # fmt: skip
    text = _JSON_SECRET.sub(lambda m: m.group(1) + recon.mask(m.group(2)) + m.group(3), text)
    text = _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", text)

    def card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return f"[card …{digits[-4:]}]" if 13 <= len(digits) <= 19 and _luhn(digits) else m.group(0)

    return _CARD.sub(card, text)


def redact_header(name: str, value: str) -> str:
    low = name.lower()
    if low == "set-cookie":
        cname, _, rest = value.partition("=")
        attrs = rest.split(";", 1)[1] if ";" in rest else ""
        return f"{cname}=[REDACTED]" + (f";{attrs}" if attrs else "")
    if low == "cookie":
        return "; ".join(f"{c.split('=', 1)[0].strip()}=[REDACTED]" for c in value.split(";") if c.strip())
    if low in SENSITIVE_HEADERS:
        scheme = value.split(" ", 1)[0] if " " in value else ""
        return f"{scheme} [REDACTED]".strip()
    return redact(value)


# --- corroboration --------------------------------------------------------------------------------

_LFI = re.compile(r"\broot:[^:\n]*:0:0:|\[(?:boot loader|fonts|extensions)\]", re.I)
_SQL_ERR = re.compile(
    r"SQL syntax|SQLSTATE\[|ORA-\d{4,}|unclosed quotation mark|syntax error at or near|SQLITE_ERROR|"
    r"SQLite3::|PG::SyntaxError|mysql_fetch|near \"[^\"]*\": syntax error",
    re.I,
)


def _host(value: str) -> str:
    v = value if "://" in value or value.startswith("//") else "//" + value
    return (urlsplit(v).hostname or "").lower()


def class_check(cls: str, url: str, resp: Response, data: str = "") -> tuple[str, str]:
    """(confirmed | failed | n/a, signal) from facts in the raw response only."""
    body = resp.text
    values = [v for _, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    values += [v for _, v in parse_qsl(data, keep_blank_values=True)] if data and "=" in data else []
    if cls == "lfi":
        m = _LFI.search(body)
        return ("confirmed", f"file signature in body: {m.group(0)!r}") if m else ("failed", "no file signature")
    if cls == "sqli":
        m = _SQL_ERR.search(body)
        return ("confirmed", f"database error in body: {m.group(0)!r}") if m else ("failed", "no database error")
    if cls == "open-redirect":
        want = next((_host(v) for v in values if v.startswith("//") or "://" in v), "")
        got = _host(resp.location) if resp.location else ""
        if want and got == want and 300 <= resp.status < 400:
            return "confirmed", f"{resp.status} Location host is {got}, the host in the parameter"
        return "failed", f"Location host {got or 'none'} is not the parameter's host {want or '(none given)'}"
    if cls == "xss":
        ctype = resp.header("content-type").lower()
        for v in values:
            if ("<" in v or '"' in v) and v in body:
                if "html" in ctype or not ctype:
                    return "confirmed", "the injected value came back unencoded in HTML (reflection, not execution)"
                return "failed", f"reflected only inside {ctype.split(';')[0]}, not HTML"
        return "failed", 'no injected value with < or " came back unencoded'
    return "n/a", "no fact check for this class"


def corroborate(
    resp: Response, url: str, expect: list[str], absent: list[str], cls: str | None, data: str = ""
) -> tuple[str, list[str]]:
    raw = "\n".join(f"{k}: {v}" for k, v in resp.headers) + "\n\n" + resp.text
    lines, results = [], []
    for text in expect:
        n = raw.count(text)
        results.append(n > 0)
        lines.append(f'expect "{redact(text)}" → {"found" if n else "NOT found"}{f" ({n}×)" if n > 1 else ""}')
    for text in absent:
        n = raw.count(text)
        results.append(n == 0)
        lines.append(f'absent "{redact(text)}" → {"absent" if n == 0 else f"PRESENT ({n}×)"}')
    if cls:
        tag, signal = class_check(cls, url, resp, data)
        if tag != "n/a":
            results.append(tag == "confirmed")
        lines.append(f"class {cls} → {tag}: {signal}")
    if resp.status == 0:
        return "failed", [f"no response: {resp.error}", *lines]
    if not results:
        return "n/a", lines or ["nothing to check: no --expect, --absent or --class"]
    return ("confirmed" if all(results) else "failed"), lines


# --- files ----------------------------------------------------------------------------------------


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _next_id(folder: Path, finding: str) -> str:
    nums = [int(m.group(1)) for p in folder.glob(f"{finding}-*.md") if (m := re.search(r"-(\d{2,3})\.md$", p.name))]
    return f"{finding}-{(max(nums) + 1 if nums else 1):02d}"


def _render(
    eid: str, finding: str, note: str, resp: Response, data: str, tag: str, lines: list[str], meta: dict
) -> str:
    parts = urlsplit(resp.url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    req = [f"{resp.method} {redact(target)} HTTP/1.1", f"Host: {parts.netloc}"]
    req += [f"{k}: {redact_header(k, v)}" for k, v in resp.request_headers.items()]
    if data:
        req += ["", redact(data)[:2000]]
    head = [f"HTTP/1.1 {resp.status}" if resp.status else f"(no response: {resp.error})"]
    head += [f"{k}: {redact_header(k, v)}" for k, v in resp.headers]
    body = redact(resp.text)
    excerpt = body[:MAX_EXCERPT]
    more = len(body) - len(excerpt)
    out = [
        f"# Evidence {eid}",
        "",
        MARK + json.dumps(meta, ensure_ascii=False) + " -->",
        "",
        f"- **Captured by** `bountyproof evidence get` (code, not an agent), {meta['captured_at']}.",
        f"- **Finding:** {finding}" + (f". **What it shows:** {redact(note)}" if note else ""),
        f"- **Exchange:** {resp.method} {redact(resp.url)} → {resp.status or 'no response'} "
        f"({len(resp.body)} bytes, {resp.elapsed_ms} ms). Redirects are not followed.",
        f"- **Corroboration: {tag}** (checked by code on the raw response, before masking)",
        *[f"  - {line}" for line in lines],
        f"- Raw body SHA-256: `{meta['body_sha256']}`. Masked below: cookies, tokens, secrets, emails, card numbers.",
        "",
        "## Request",
        "",
        "```http",
        *req,
        "```",
        "",
        "## Response",
        "",
        "```http",
        *head,
        "",
        excerpt.replace("```", "`​``"),
        "```",
    ]
    if more > 0:
        out.append(f"\n({more} more characters of the body not shown.)")
    return "\n".join(out) + "\n"


def capture(
    ws: Path,
    finding: str,
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: str = "",
    expect: list[str] | None = None,
    absent: list[str] | None = None,
    cls: str | None = None,
    note: str = "",
    client: Client | None = None,
) -> tuple[Path, str, list[str]]:
    if not ID_RE.match(finding):
        raise ValueError(f"finding ID {finding!r} should look like H-001")
    client = client or Client(ws, rate=1.0, budget=5, methods=ALL_METHODS, tool="bountyproof evidence")
    resp = client.request(method, url, headers=headers or {}, data=data.encode("utf-8") if data else None)
    tag, lines = corroborate(resp, url, list(expect or []), list(absent or []), cls, data)
    folder = ws / "notes" / "evidence"
    folder.mkdir(parents=True, exist_ok=True)
    eid = _next_id(folder, finding)
    meta = {
        "id": eid,
        "finding": finding,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "method": resp.method,
        "url": redact(url),
        "status": resp.status,
        "body_sha256": _sha(resp.body),
        "corroboration": tag,
    }
    text = _render(eid, finding, note, resp, data, tag, lines, meta)
    path = folder / f"{eid}.md"
    path.write_text(text, encoding="utf-8", newline="\n")
    entry = {**meta, "file": f"notes/evidence/{eid}.md", "file_sha256": _sha(text.encode("utf-8"))}
    with (folder / "index.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return path, tag, lines


# --- verify ---------------------------------------------------------------------------------------


def _index(folder: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    idx = folder / "index.jsonl"
    if not idx.is_file():
        return out
    for line in idx.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            out[entry["id"]] = entry
    return out


def status_of(ws: Path, eid: str, index: dict[str, dict]) -> tuple[str, str]:
    """(ok | missing | not-captured | edited | failed, detail)."""
    path = ws / "notes" / "evidence" / f"{eid}.md"
    entry = index.get(eid)
    if not path.is_file():
        return "missing", "the file doesn't exist"
    if entry is None:
        return "not-captured", "not in index.jsonl: written by hand, not by `bountyproof evidence get`"
    if _sha(path.read_bytes()) != entry.get("file_sha256"):
        return "edited", "the file changed after it was captured"
    if entry.get("corroboration") == "failed":
        return "failed", "the code's check failed: the response doesn't show what was expected"
    return "ok", f"{entry.get('method')} {entry.get('url')} → {entry.get('status')}, {entry.get('corroboration')}"


def verify(ws: Path, sources: list[Path] | None = None) -> tuple[list[dict], Path]:
    folder = ws / "notes" / "evidence"
    index = _index(folder)
    if sources is None:
        sources = [ws / "notes" / "case-file.md", *sorted((ws / "reports").glob("*.md"))]
    rows: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for src in sources:
        if not src.is_file():
            continue
        rel = src.relative_to(ws).as_posix() if src.is_relative_to(ws) else str(src)
        for m in CITE_RE.finditer(src.read_text(encoding="utf-8", errors="replace")):
            eid = m.group(1)
            if (rel, eid) in seen:
                continue
            seen.add((rel, eid))
            state, detail = status_of(ws, eid, index)
            rows.append({"cited_in": rel, "id": eid, "state": state, "detail": detail})
    cited = {r["id"] for r in rows}
    for path in sorted(folder.glob("*.md")) if folder.is_dir() else []:
        eid = path.stem
        if path.name == "VERIFY.md" or eid in cited:
            continue
        state, detail = status_of(ws, eid, index)
        rows.append({"cited_in": "(not cited)", "id": eid, "state": state, "detail": detail})
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / "VERIFY.md"
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    lines = [
        "# Evidence check",
        "",
        f"Written by `bountyproof evidence verify` (code, not an agent) at {stamp}. For each evidence file the",
        "case file or a report cites: it exists, `bountyproof evidence get` captured it, nobody edited it",
        "afterwards, and the code's check of the response didn't fail. `ok` is not a verdict: the judge still",
        "reads the exchange. Anything else means that citation proves nothing.",
        "",
        "| Cited in | Evidence | State | Detail |",
        "|---|---|---|---|",
        *[f"| {r['cited_in']} | {r['id']} | **{r['state']}** | {r['detail']} |" for r in rows],
    ]
    if not rows:
        lines.append("| - | - | - | nothing cites notes/evidence/ yet |")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return rows, out


# --- CLI ------------------------------------------------------------------------------------------


def add_get_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("finding", help="the finding it belongs to, e.g. H-001")
    p.add_argument("url", help="the full URL, in scope")
    p.add_argument(
        "-X", "--method", default="GET", help="GET (default) or HEAD; others only without confirmStateChanging"
    )
    p.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'", help="a request header")
    p.add_argument("-d", "--data", default="", help="request body (text)")
    p.add_argument("--data-file", help="request body from a file")
    p.add_argument("--expect", action="append", default=[], metavar="TEXT", help="text the response must contain")
    p.add_argument("--absent", action="append", default=[], metavar="TEXT", help="text the response must NOT contain")
    p.add_argument("--class", dest="cls", choices=CLASSES, help="also run this class's fact check")
    p.add_argument("--note", default="", help="what this exchange shows, in one line")


def add_verify_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("files", nargs="*", help="files to check (default: notes/case-file.md and reports/*.md)")


def cmd_get(ws: Path, args: argparse.Namespace) -> int:
    headers: dict[str, str] = {}
    for h in args.header:
        name, sep, value = h.partition(":")
        if not sep or not name.strip():
            print(f"error: header {h!r} isn't 'Name: value'", file=sys.stderr)
            return 2
        headers[name.strip()] = value.strip()
    data = Path(args.data_file).read_text(encoding="utf-8") if args.data_file else args.data
    try:
        path, tag, lines = capture(
            ws, args.finding, args.url, method=args.method, headers=headers, data=data, expect=args.expect,
            absent=args.absent, cls=args.cls, note=args.note,
        )  # fmt: skip
    except OutOfScope as e:
        print(f"error: not sent: {e}", file=sys.stderr)
        return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"Saved {path.relative_to(ws).as_posix()}: corroboration {tag}")
    for line in lines:
        print(f"  {line}")
    print("Cite it in the case file by its path. Don't edit it: `bountyproof evidence verify` will flag the change.")
    return 0


def cmd_verify(ws: Path, args: argparse.Namespace) -> int:
    sources = [Path(f).resolve() for f in args.files] if args.files else None
    rows, out = verify(ws, sources)
    bad = [r for r in rows if r["state"] != "ok" and r["cited_in"] != "(not cited)"]
    print(f"{len(rows)} evidence reference(s): {len(rows) - len(bad)} fine, {len(bad)} that prove nothing.")
    for r in bad:
        print(f"  {r['cited_in']}: {r['id']} {r['state']}: {r['detail']}")
    print(f"Wrote {out.relative_to(ws).as_posix()} for the judge.")
    return 1 if bad else 0
