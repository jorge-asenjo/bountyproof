"""White-box: which version runs on the in-scope host, and which one is cloned in source/.

Public source often lags the build a program deploys. Discoverers sharded over an older tag rank
leads against code paths that may have changed since. The recon notes the version the host shows
(headers, a generator tag, a version endpoint) and compares it with each clone's tag, so the hunt
can check out the right tag, or hand the discoverers the release-notes delta, before discovery.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

# Asked only in white-box (there is a clone to compare with), on each seed's origin. GET, in scope,
# through the recon's client like everything else.
VERSION_PATHS = ("/version", "/api/version", "/version.json", "/actuator/info", "/info", "/build-info")

_V = r"v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)"
_SEMVER = re.compile(rf"(?<![\w.]){_V}(?![\w.])")
_NEAR = re.compile(rf"\b(?:version|release|build)\b[\"'\s:=]{{1,6}}{_V}(?![\w.])", re.IGNORECASE)
_GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.IGNORECASE)
_HEADER = re.compile(r"version|release|build", re.IGNORECASE)
STRENGTH = {"endpoint": 0, "header": 1, "generator": 2, "page": 3}


@dataclass(frozen=True)
class Hint:
    version: str
    where: str
    how: str  # endpoint, header, generator or page
    detail: str = ""


@dataclass(frozen=True)
class Clone:
    repo: str
    tag: str = ""  # nearest tag reachable from HEAD
    describe: str = ""  # e.g. v1.4.0-12-gabc1234
    latest_tag: str = ""  # highest version tag in the clone
    commit: str = ""
    note: str = ""


def _walk_json(value, path: str = "", depth: int = 0):  # noqa: ANN001, ANN202
    if depth > 4:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk_json(v, f"{path}.{k}" if path else str(k), depth + 1)
    elif isinstance(value, str):
        yield path, value


def hints(headers: list[tuple[str, str]], text: str, where: str, endpoint: bool = False) -> list[Hint]:
    """Versions a response shows: version-like headers, a generator meta tag, version fields of a JSON
    body (from a version endpoint), and "version 1.2.3" in a page."""
    out: list[Hint] = []
    for name, value in headers:
        if _HEADER.search(name) and (m := _SEMVER.search(value)):
            out.append(Hint(m.group(1), where, "header", name))
    for content in _GENERATOR.findall(text[:200_000]):
        if m := _SEMVER.search(content):
            out.append(Hint(m.group(1), where, "generator", content[:80]))
    body = text.lstrip()
    if endpoint and body.startswith("{"):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        for key, value in _walk_json(data):
            if _HEADER.search(key.rsplit(".", 1)[-1]) and (m := _SEMVER.fullmatch(value.strip())):
                out.append(Hint(m.group(1), where, "endpoint", key))
    elif endpoint and (m := _SEMVER.search(body[:200])):
        out.append(Hint(m.group(1), where, "endpoint", body[:40].strip()))
    else:
        for m in list(_NEAR.finditer(text[:200_000]))[:5]:
            out.append(Hint(m.group(1), where, "page", m.group(0)[:60]))
    seen, unique = set(), []
    for h in out:
        if (h.version, h.where, h.how) not in seen:
            seen.add((h.version, h.where, h.how))
            unique.append(h)
    return unique


def key(version: str) -> tuple[int, ...] | None:
    m = re.match(r"v?(\d+)\.(\d+)(?:\.(\d+))?", version.strip())
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    return proc.stdout.strip() if proc.returncode == 0 else ""


def clones(ws: Path) -> list[Clone]:
    source = ws / "source"
    if not source.is_dir() or shutil.which("git") is None:
        return []
    out = []
    for repo in sorted(p for p in source.iterdir() if (p / ".git").exists()):
        tags = [t for t in _git(repo, "tag", "--list").splitlines() if key(t)]
        latest = max(tags, key=lambda t: key(t) or (), default="")
        tag = _git(repo, "describe", "--tags", "--abbrev=0")
        note = "" if tags else "no version tags in the clone (a shallow clone? `git fetch --tags`)"
        out.append(
            Clone(
                repo=repo.name,
                tag=tag,
                describe=_git(repo, "describe", "--tags", "--always"),
                latest_tag=latest,
                commit=_git(repo, "rev-parse", "--short", "HEAD"),
                note=note,
            )
        )
    return out


def _status(deployed: list[str], clone: Clone) -> str:
    mine = key(clone.tag) if clone.tag else None
    if not deployed or mine is None:
        return "unknown"
    keys = [k for k in (key(v) for v in deployed) if k]
    if mine in keys:
        return "same"
    return "deployed-newer" if keys and keys[0] > mine else "deployed-older" if keys else "unknown"


def _advice(status: str, deployed: str, clone: Clone) -> str:
    if status == "deployed-newer":
        if clone.latest_tag and key(clone.latest_tag) and key(clone.latest_tag) >= key(deployed):
            return (
                f"the clone has a newer tag, `{clone.latest_tag}`: check out the tag that matches `{deployed}` "
                "before discovery"
            )
        return (
            f"the clone has no tag for `{deployed}`: `git fetch --tags` and check it out if the repo has it; "
            "otherwise write the release-notes delta to `notes/version-delta.md` and give it to every discoverer"
        )
    if status == "deployed-older":
        return f"the clone is ahead of production: check out the tag that matches `{deployed}` before discovery"
    if status == "unknown":
        return "compare by hand (manual, release notes, footer) and write the result in `notes/case-file.md` facts"
    return ""


def check(ws: Path, found: list[Hint]) -> dict:
    """{} in black-box (nothing cloned). Otherwise the hints, the clones and a status per clone."""
    cl = clones(ws)
    if not cl:
        return {}
    ordered = sorted(found, key=lambda h: STRENGTH.get(h.how, 9))
    deployed = list(dict.fromkeys(h.version for h in ordered))
    rows = []
    for c in cl:
        status = _status(deployed, c)
        rows.append({**asdict(c), "status": status, "advice": _advice(status, deployed[0] if deployed else "", c)})
    return {"deployed": [asdict(h) for h in ordered], "clones": rows}


FLAGS = {
    "same": "same as deployed",
    "deployed-newer": "**DIFFERS: deployed is newer**",
    "deployed-older": "**DIFFERS: the clone is newer**",
    "unknown": "not compared",
}


def _where(h: dict) -> str:
    detail = f" {h['detail']}" if h.get("detail") else ""
    return f"`{h['version']}` ({h['how']}{detail} at `{h['where']}`)"


def markdown(result: dict) -> list[str]:
    """Lines for the recon block of notes/attack-surface.md."""
    if not result:
        return []
    shown = result["deployed"][:3]
    seen = ", ".join(_where(h) for h in shown) or "nothing found (no version header, generator tag or version endpoint)"
    lines = [f"- **Version deployed:** {seen}"]
    for c in result["clones"]:
        at = f"`{c['tag']}`" if c["tag"] else "no tag"
        flag = FLAGS[c["status"]]
        extra = f"; {c['note']}" if c["note"] else ""
        lines.append(f"  - `source/{c['repo']}` at {at} ({c['describe'] or c['commit']}): {flag}{extra}.")
        if c["advice"]:
            lines.append(f"    Next: {c['advice']}.")
    return lines
