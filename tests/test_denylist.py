"""scripts/denylist.py: private names hashed with a key, matched in files, paths and commits."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import denylist as d  # noqa: E402

KEY = b"test-key"
LOCAL = [
    "# comment",
    "",
    "zorblax",  # inside words
    r"\bquintec\b",  # whole word only
    "velmora ?dask",  # two words, optional space
    r"\bfrintel-ops\b",
    "aquí.example",  # accent and a dot
    r"c:[\/]+users[\/]+tobmer",
]


def scanner(tmp_path: Path, lines: list[str] = LOCAL, key: bytes = KEY) -> d.Scanner:
    src = tmp_path / "denylist.txt"
    src.write_text("\n".join(lines), encoding="utf-8")
    target = tmp_path / ".denylist.sha256"
    d.build(key, src, target)
    return d.Scanner(key, *d.load(key, target))


@pytest.mark.parametrize(
    "line",
    [
        "the zorblax team",
        "ZORBLAX",
        "api.zorblax-staging.example",
        "myzorblaxcorp",  # inside a word, like the hook's grep
        "quintec",
        "Quintec, again",
        "velmora dask",
        "Velmora-Dask",
        "velmoradask",
        "the VelmoraDask app",
        "frintel-ops",
        "frintel ops",
        "frintelops",
        "AQUI.example",  # accent dropped
        "aquí example",
        r"C:\Users\Tobmer\Downloads",
        "c:/users/tobmer",
        "ｚｏｒｂｌａｘ",  # full-width letters
    ],
)
def test_catches_every_form(tmp_path, line):
    assert scanner(tmp_path).line_hits(line)


@pytest.mark.parametrize(
    "line",
    [
        "zorbla x",
        "quintecs",  # whole-word term inside a longer word
        "subquintec",
        "velmora",  # one word of a two-word term
        "dask velmora",
        "frintel",
        "clean text about scope guards",
        "",
    ],
)
def test_lets_clean_text_through(tmp_path, line):
    assert not scanner(tmp_path).line_hits(line)


def test_the_hash_file_never_holds_a_name(tmp_path):
    scanner(tmp_path)
    text = (tmp_path / ".denylist.sha256").read_text(encoding="utf-8").lower()
    for term in ("zorblax", "quintec", "velmora", "frintel", "tobmer", "aqui"):
        assert term not in text
    rows = [r for r in text.splitlines() if not r.startswith("#")]
    assert rows and all(r[:2] in ("w ", "s ") and len(r) == 66 for r in rows)


def test_another_key_fails_closed(tmp_path):
    scanner(tmp_path)
    with pytest.raises(d.CantCheck, match="key doesn't match"):
        d.load(b"other-key", tmp_path / ".denylist.sha256")


def test_a_missing_or_malformed_list_fails_closed(tmp_path):
    with pytest.raises(d.CantCheck, match="missing"):
        d.load(KEY, tmp_path / "nope")
    bad = tmp_path / "bad"
    bad.write_text("w notahash\n", encoding="utf-8")
    with pytest.raises(d.CantCheck, match="bad:1"):
        d.load(KEY, bad)


def test_an_unknown_regex_piece_stops_the_build(tmp_path):
    with pytest.raises(d.CantCheck, match="regex"):
        scanner(tmp_path, ["foo(bar|baz)"])


def test_scan_reports_where_but_never_what(tmp_path, capsys):
    s = scanner(tmp_path)
    found = d.scan(s, [("notes/zorblax.md", "notes/zorblax.md", b"line one\nmeet Quintec\n")])
    out = capsys.readouterr().out
    assert found == 2
    assert "notes/zorblax.md:path" in out and "notes/zorblax.md:2" in out
    assert "Quintec" not in out.split(":2:")[1]


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, encoding="utf-8"
    ).stdout.strip()


def test_a_name_added_then_removed_in_a_branch_is_still_caught(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    (repo / "a.md").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "a.md").write_text("clean\nhello zorblax\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "leak")
    (repo / "a.md").write_text("clean\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "for velmora dask")  # and one in a message
    monkeypatch.setattr(d, "REPO", repo)
    s = scanner(tmp_path)
    assert d.scan(s, [(f, f, data) for f, data in d.tracked()]) == 0  # the tree is clean
    labels = [label for label, _, _ in d.commits(f"{base}..HEAD")]
    assert len(labels) == 4  # two messages, two versions of a.md
    assert d.scan(s, d.commits(f"{base}..HEAD")) == 2


def test_the_committed_list_is_well_formed():
    rows = [
        r
        for r in (ROOT / "scripts" / ".denylist.sha256").read_text(encoding="utf-8").splitlines()
        if r and not r.startswith("#")
    ]
    assert len(rows) > 1
    assert all(r[:2] in ("w ", "s ") and d._HEX.fullmatch(r[2:]) for r in rows)
