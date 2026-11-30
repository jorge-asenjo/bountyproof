"""`bountyproof evidence`: exchanges saved by code, masked, tagged, and checked when cited."""

from __future__ import annotations

import json

import pytest
from recon_site import FAKE_JWT, Site

from bountyproof import cli, evidence
from bountyproof.recon_http import Client, OutOfScope

SCOPE = {"inScope": ["127.0.0.1"], "uaTag": "bp-test", "requireConfirm": False}


@pytest.fixture
def site():
    with Site() as s:
        yield s


@pytest.fixture
def ws(make_ws):
    return make_ws(**SCOPE)


def _get(ws, url, **kw):
    client = Client(ws, rate=0, methods=evidence.ALL_METHODS)
    return evidence.capture(ws, kw.pop("finding", "H-001"), url, client=client, **kw)


def test_capture_saves_a_masked_exchange(ws, site):
    path, tag, lines = _get(
        ws, site.base + "/api/users/1", headers={"Cookie": "sid=mysession; theme=dark"}, expect=["bob@corp.example"]
    )
    assert path.name == "H-001-01.md" and tag == "confirmed"
    text = path.read_text(encoding="utf-8")
    assert "mysession" not in text and "sid=[REDACTED]; theme=[REDACTED]" in text
    assert "supersecret" not in text and "sid=[REDACTED]; HttpOnly" in text
    assert FAKE_JWT not in text and "bob@corp.example" not in text and "b***@corp.example" in text
    assert 'expect "b***@corp.example" → found' in text  # checked raw, shown masked
    assert "bp-test" in site.requests[0]["headers"]["User-Agent"]
    entry = json.loads((ws / "notes" / "evidence" / "index.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert entry["id"] == "H-001-01" and entry["corroboration"] == "confirmed" and len(entry["body_sha256"]) == 64


def test_numbering_and_expect_not_found(ws, site):
    _get(ws, site.base + "/api/users/1")
    path, tag, lines = _get(ws, site.base + "/api/users/1", expect=["alice"], absent=["bob@corp.example"])
    assert path.name == "H-001-02.md" and tag == "failed"
    assert any("NOT found" in line for line in lines) and any("PRESENT" in line for line in lines)


def test_nothing_to_check_is_na(ws, site):
    _, tag, _ = _get(ws, site.base + "/api/users/1")
    assert tag == "n/a"


@pytest.mark.parametrize(
    ("cls", "path", "tag"),
    [
        ("lfi", "/file?name=../../etc/passwd", "confirmed"),
        ("lfi", "/api/users/1", "failed"),
        ("sqli", "/item?id=1'", "confirmed"),
        ("sqli", "/api/users/1", "failed"),
        ("open-redirect", "/redirect?url=https://attacker.example/x", "confirmed"),
        ("open-redirect", "/redirect?url=/home", "failed"),
        ("xss", '/search?q=<b id="z1">', "confirmed"),
        ("xss", '/api/search?q=<b id="z1">', "failed"),  # only inside JSON
    ],
)
def test_class_checks(ws, site, cls, path, tag):
    _, got, lines = _get(ws, site.base + path, cls=cls)
    assert got == tag, lines


def test_xss_tag_never_claims_execution(ws, site):
    _, _, lines = _get(ws, site.base + '/search?q=<b id="z1">', cls="xss")
    assert "not execution" in " ".join(lines)


def test_capture_refuses_out_of_scope(ws, site):
    with pytest.raises(OutOfScope):
        _get(ws, "http://evil.example/")
    assert not (ws / "notes" / "evidence").exists() and not site.requests


def test_state_changing_needs_the_flag_off(make_ws, site):
    ws = make_ws(**{**SCOPE, "confirmStateChanging": True})
    with pytest.raises(OutOfScope, match="confirmStateChanging"):
        _get(ws, site.base + "/login", method="POST", data="a=1")
    assert not site.requests


def test_state_changing_allowed_when_the_program_allows_it(ws, site):
    path, tag, _ = _get(ws, site.base + "/login", method="POST", data="password=hunter2xyz", expect=['"ok": true'])
    assert tag == "confirmed" and site.requests[0]["method"] == "POST"


def test_redirects_are_recorded_not_followed(ws, site):
    path, _, _ = _get(ws, site.base + "/out")
    assert [r["path"] for r in site.requests] == ["/out"]
    assert "Location: http://evil.example/landing" in path.read_text(encoding="utf-8")


def test_verify_flags_missing_edited_and_hand_written(ws, site):
    good, _, _ = _get(ws, site.base + "/api/users/1", expect=["bob@corp.example"])
    edited, _, _ = _get(ws, site.base + "/api/users/1", finding="H-002", expect=["bob"])
    bad, _, _ = _get(ws, site.base + "/api/users/1", finding="H-003", expect=["alice"])
    edited.write_text(edited.read_text(encoding="utf-8").replace("200", "201"), encoding="utf-8")
    (ws / "notes" / "evidence" / "H-004-01.md").write_text("# made up\n", encoding="utf-8")
    case = ws / "notes" / "case-file.md"
    case.write_text(
        case.read_text(encoding="utf-8")
        + "\nH-001: see notes/evidence/H-001-01.md\nH-002: notes/evidence/H-002-01.md\n"
        "H-003: notes/evidence/H-003-01.md\nH-004: notes/evidence/H-004-01.md\nH-005: notes/evidence/H-005-01.md\n",
        encoding="utf-8",
    )
    rows, out = evidence.verify(ws)
    states = {r["id"]: r["state"] for r in rows}
    assert states == {
        "H-001-01": "ok", "H-002-01": "edited", "H-003-01": "failed", "H-004-01": "not-captured", "H-005-01": "missing",
    }  # fmt: skip
    text = out.read_text(encoding="utf-8")
    assert "| notes/case-file.md | H-002-01 | **edited** |" in text


def test_verify_reads_reports_too(ws, site):
    _get(ws, site.base + "/api/users/1", expect=["bob"])
    (ws / "reports").mkdir(exist_ok=True)
    (ws / "reports" / "H-001-v1.md").write_text("Proof: notes/evidence/H-001-01.md", encoding="utf-8")
    rows, _ = evidence.verify(ws)
    assert [(r["cited_in"], r["state"]) for r in rows] == [("reports/H-001-v1.md", "ok")]


def test_cli_get_and_verify(ws, site, monkeypatch, capsys):
    monkeypatch.chdir(ws)
    code = cli.main(["evidence", "get", "H-001", site.base + "/api/users/1", "--expect", "bob", "--note", "B's user"])
    assert code == 0 and "corroboration confirmed" in capsys.readouterr().out
    assert cli.main(["evidence", "verify"]) == 0
    case = ws / "notes" / "case-file.md"
    case.write_text("cites notes/evidence/H-009-01.md\n", encoding="utf-8")
    assert cli.main(["evidence", "verify"]) == 1
    assert cli.main(["evidence", "get", "H-001", "http://evil.example/"]) == 2
    assert cli.main(["evidence", "get", "nope", site.base + "/"]) == 2


@pytest.mark.parametrize(
    ("raw", "hidden"),
    [
        ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
        ('{"password":"hunter2hunter2"}', "hunter2hunter2"),
        ('{"accessToken":"' + "x" * 16 + '"}', "x" * 16),
        ("card 4111 1111 1111 1111 on file", "4111 1111 1111 1111"),
    ],
)
def test_redact(raw, hidden):
    name, _, value = raw.partition(": ")
    out = evidence.redact_header(name, value) if raw.startswith("Authorization") else evidence.redact(raw)
    assert hidden not in out


def test_redact_keeps_ordinary_numbers():
    assert evidence.redact("order 1234567890123 total 42") == "order 1234567890123 total 42"
