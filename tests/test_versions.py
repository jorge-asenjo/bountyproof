"""White-box: the version the in-scope host runs against the tag cloned in source/ (#17)."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest
from recon_site import Site
from test_recon import SCHEMA, SCOPE, _run, _validate

from bountyproof import versions

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "tag.gpgSign=false"]


def _repo(path, tags, checkout=None):
    path.mkdir(parents=True)
    run = {"cwd": path, "check": True, "capture_output": True}
    subprocess.run([*GIT, "init", "-q"], **run)
    for i, tag in enumerate(tags):
        (path / "app.py").write_text(f"VERSION = {i}\n", encoding="utf-8")
        subprocess.run([*GIT, "add", "-A"], **run)
        subprocess.run([*GIT, "commit", "-q", "-m", f"c{i}"], **run)
        if tag:
            subprocess.run([*GIT, "tag", tag], **run)
    if checkout:
        subprocess.run([*GIT, "checkout", "-q", checkout], **run)
    return path


def test_hints_from_headers_generator_endpoint_and_page():
    headers = [("X-App-Version", "v1.4.2"), ("Server", "nginx/1.25.3"), ("Content-Type", "text/html")]
    page = '<meta name="generator" content="Acme CMS 2.1"><footer>Release 1.4.2 · 3 items, 1.5 MB</footer>'
    found = versions.hints(headers, page, "https://app.example.com/")
    assert [(h.version, h.how) for h in found] == [("1.4.2", "header"), ("2.1", "generator"), ("1.4.2", "page")]
    body = json.dumps({"build": {"version": "1.6.0", "time": "2026-11-02"}, "git": {"commit": "abc"}})
    (h,) = versions.hints([], body, "https://app.example.com/actuator/info", endpoint=True)
    assert (h.version, h.how, h.detail) == ("1.6.0", "endpoint", "build.version")
    (h,) = versions.hints([], "v1.6.0\n", "https://app.example.com/version", endpoint=True)
    assert h.version == "1.6.0"
    assert versions.hints([("Server", "nginx/1.25.3")], "<p>about 3.5 hours</p>", "x") == []


def test_version_keys_compare_numerically():
    assert versions.key("v1.10.0") > versions.key("1.9.3")
    assert versions.key("1.6") == versions.key("v1.6.0")
    assert versions.key("main") is None


def test_blackbox_has_no_version_check(make_ws):
    assert versions.check(make_ws(), [versions.Hint("1.6.0", "x", "header")]) == {}


@needs_git
def test_deployed_newer_without_a_tag_asks_for_the_release_notes_delta(make_ws):
    ws = make_ws("whitebox")
    _repo(ws / "source" / "app", ["v1.0.0", None])
    result = versions.check(ws, [versions.Hint("1.6.0", "https://app.example.com/actuator/info", "endpoint")])
    (clone,) = result["clones"]
    assert (clone["tag"], clone["status"]) == ("v1.0.0", "deployed-newer")
    assert clone["describe"].startswith("v1.0.0-1-g")
    assert "notes/version-delta.md" in clone["advice"] and "git fetch --tags" in clone["advice"]
    text = "\n".join(versions.markdown(result))
    assert "**DIFFERS: deployed is newer**" in text and "`1.6.0` (endpoint at" in text


@needs_git
def test_newer_tag_in_the_clone_says_check_it_out(make_ws):
    ws = make_ws("whitebox")
    _repo(ws / "source" / "app", ["v1.0.0", "v1.6.0"], checkout="v1.0.0")
    (clone,) = versions.check(ws, [versions.Hint("1.6.0", "x", "header")])["clones"]
    assert clone["status"] == "deployed-newer" and "`v1.6.0`" in clone["advice"]
    assert "version-delta" not in clone["advice"]


@needs_git
def test_same_older_and_unknown(make_ws):
    ws = make_ws("whitebox")
    _repo(ws / "source" / "app", ["v1.6.0"])
    _repo(ws / "source" / "lib", [None])
    same = versions.check(ws, [versions.Hint("1.6", "x", "page")])["clones"]
    assert [c["status"] for c in same] == ["same", "unknown"]
    assert "git fetch --tags" in same[1]["note"]
    older = versions.check(ws, [versions.Hint("1.2.0", "x", "header")])["clones"][0]
    assert older["status"] == "deployed-older" and "ahead of production" in older["advice"]
    nothing = versions.check(ws, [])
    assert nothing["clones"][0]["status"] == "unknown"
    assert "nothing found" in "\n".join(versions.markdown(nothing))


@needs_git
def test_recon_compares_the_deployed_version_in_whitebox(make_ws):
    ws = make_ws("whitebox", **SCOPE)
    _repo(ws / "source" / "acme", ["v1.0.0"])
    with Site() as site:
        res, _, surface, mf = _run(ws, site, probe=0)
    assert "/actuator/info" in site.paths()
    assert res.versions["clones"][0]["status"] == "deployed-newer"
    assert "Version deployed:** `1.6.0` (endpoint build.version" in surface.read_text(encoding="utf-8")
    data = json.loads(mf.read_text(encoding="utf-8"))
    assert data["versions"]["deployed"][0]["version"] == "1.6.0"
    assert not list(_validate(data, json.loads(SCHEMA.read_text(encoding="utf-8")), "$"))


def test_recon_asks_no_version_endpoint_in_blackbox(make_ws):
    ws = make_ws(**SCOPE)
    with Site() as site:
        res, _, surface, _ = _run(ws, site, probe=0)
    assert not any(p in site.paths() for p in versions.VERSION_PATHS)
    assert res.versions == {} and "Version deployed" not in surface.read_text(encoding="utf-8")


def test_the_prompts_act_on_a_version_mismatch():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    read = {rel: (root / rel).read_text(encoding="utf-8") for rel in (
        "prompts/00-setup-program.md", "prompts/01-recon.md", "prompts/02-static-analysis.md",
        "agents/discoverer.md", "skills/hunt/SKILL.md",
    )}  # fmt: skip
    assert "git fetch --tags" in read["prompts/00-setup-program.md"]
    assert "Deployed:" in read["prompts/00-setup-program.md"]
    for rel in ("prompts/01-recon.md", "prompts/02-static-analysis.md", "agents/discoverer.md", "skills/hunt/SKILL.md"):
        assert "notes/version-delta.md" in read[rel], rel
    assert "DIFFERS" in read["prompts/01-recon.md"]
