"""Radar's HackerOne fetch step, run offline with a fake curl.

Extracts the bash of the "Fetch listing and diff against state" step from the workflow and runs it
against recorded responses: the Hacker API listing and scopes (with credentials) and the public
GraphQL figures (without them). Needs bash and jq; skipped where they don't run.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / "radar" / "workflows" / "radar-hackerone.yml"
TEAM = json.loads((Path(__file__).parent / "fixtures" / "hackerone" / "public-team.json").read_text("utf-8"))


def _bash_with_jq() -> str | None:
    bash = shutil.which("bash")
    if not bash:
        return None
    try:
        ok = subprocess.run([bash, "-c", "command -v jq && command -v date"], capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return bash if ok.returncode == 0 else None


BASH = _bash_with_jq()
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash with jq")


def fetch_step() -> str:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if "name: Fetch listing and diff against state" in line)
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip()) + 2
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


LISTING = {
    "data": [
        {
            "attributes": {
                "handle": "acme",
                "name": "Acme",
                "offers_bounties": True,
                "submission_state": "open",
                "state": "public_mode",
                "started_accepting_at": None,
                "currency": "usd",
            }
        },
        {
            "attributes": {
                "handle": "quiet-co",
                "name": "Quiet Co",
                "offers_bounties": True,
                "submission_state": "open",
                "state": "soft_launched",
                "started_accepting_at": "2026-11-20T00:00:00.000Z",
                "currency": "usd",
            }
        },
        {
            "attributes": {
                "handle": "known",
                "name": "Known",
                "offers_bounties": True,
                "submission_state": "open",
                "state": "public_mode",
                "started_accepting_at": "2020-01-01T00:00:00.000Z",
            }
        },
    ],
    "links": {},
}
SCOPES = {
    "data": [
        {
            "attributes": {
                "asset_identifier": "app.target.example",
                "asset_type": "URL",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "max_severity": "critical",
            }
        }
    ],
    "links": {},
}

FAKE_CURL = """#!/usr/bin/env bash
# Answers like HackerOne from files; logs each call (one line of args) for the test to inspect.
printf '%s\\n' "$*" >> "$FAKE_DIR/calls.log"
url="${@: -1}"
for a in "$@"; do case "$a" in https://*) url="$a" ;; esac; done
case "$url" in
  https://api.hackerone.com/v1/hackers/programs/*/structured_scopes*) cat "$FAKE_DIR/scopes.json" ;;
  https://api.hackerone.com/v1/hackers/programs*) cat "$FAKE_DIR/listing.json" ;;
  https://hackerone.com/graphql)
    case "$*" in
      *acme*) cat "$FAKE_DIR/team.json" ;;
      *) echo '{"data":{"team":null}}' ;;
    esac ;;
  *) echo "unexpected URL $url" >&2; exit 22 ;;
esac
"""


def test_new_programs_carry_the_public_figures(tmp_path):
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "listing.json").write_text(json.dumps(LISTING), encoding="utf-8")
    (fake / "scopes.json").write_text(json.dumps(SCOPES), encoding="utf-8")
    (fake / "team.json").write_text(json.dumps(TEAM), encoding="utf-8")
    curl = fake / "curl"
    curl.write_bytes(FAKE_CURL.encode())
    curl.chmod(0o755)
    script = tmp_path / "fetch.sh"
    script.write_bytes(("sleep() { :; }\n" + fetch_step()).encode())

    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    state = tmp_path / "radar" / "state" / "hackerone.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"programs": {"known": {"scopes": ["x"]}}, "scope_checked_on": today}), "utf-8")
    runner = tmp_path / "runner"
    runner.mkdir()
    summary = tmp_path / "summary.md"

    env = {
        **{k: v for k, v in os.environ.items() if k in ("SYSTEMROOT", "HOME", "TMP", "TEMP", "LANG")},
        "PATH": str(fake) + os.pathsep + os.environ.get("PATH", ""),
        "FAKE_DIR": fake.as_posix(),
        "RUNNER_TEMP": runner.as_posix(),
        "GITHUB_STEP_SUMMARY": summary.as_posix(),
        "RADAR_STATE": state.as_posix(),
        "RADAR_H1_SCOPE_ALL": "false",
        "H1_USERNAME": "hunter1",
        "H1_TOKEN": "t0ken",
        "FORCE_BASELINE": "false",
        "FORCE_SCOPE_PASS": "false",
        "TEST_ALERT": "false",
    }
    run = subprocess.run(
        [BASH, script.as_posix()], capture_output=True, text=True, encoding="utf-8", env=env, timeout=120
    )
    assert run.returncode == 0, run.stdout + run.stderr

    items = [json.loads(x) for x in (runner / "radar" / "items.jsonl").read_text("utf-8").splitlines()]
    by_handle = {i["id"].split(":", 1)[1]: i for i in items}
    assert set(by_handle) == {"acme", "quiet-co"}  # "known" was already in the state

    acme = by_handle["acme"]["signals"]
    assert (acme["reports"], acme["avg_bounty_low"], acme["avg_bounty_high"], acme["base_bounty"]) == (
        1045,
        500,
        574,
        200,
    )
    assert by_handle["acme"]["launched_at"] == "2013-11-06T00:00:00.000Z"  # public launch date fills the gap

    quiet = by_handle["quiet-co"]
    assert quiet["signals"]["reports"] is None and quiet["signals"]["avg_bounty_high"] is None  # private: unknown
    assert quiet["launched_at"] == "2026-11-20T00:00:00.000Z"

    calls = (fake / "calls.log").read_text("utf-8").splitlines()
    public = [c for c in calls if "https://hackerone.com/graphql" in c]
    assert len(public) == 2
    assert not [c for c in public if "-u " in c or "t0ken" in c]  # no credentials to the public endpoint
    assert all("-u hunter1:t0ken" in c for c in calls if "api.hackerone.com" in c)
