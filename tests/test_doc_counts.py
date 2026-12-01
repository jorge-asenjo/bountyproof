"""scripts/check_doc_counts.py: counts in the docs and eval blocks match the repo."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_doc_counts as dc  # noqa: E402

BASELINE = """# Eval baseline

## Traps

| Date | Label | FP |
|---|---|---|
| 2026-11-25 | main baseline | 0/48 |
| 2026-12-01 | 05 recon | 0/48 |

## Juice Shop

| Date | Label | Let through |
|---|---|---|

## Judge cases

| Date | Label | Cases OK |
|---|---|---|
| 2026-11-28 | 03 judge | 15/15 |
"""


@pytest.fixture
def docs(tmp_path, monkeypatch):
    monkeypatch.setattr(dc, "ROOT", tmp_path)
    (tmp_path / "evals").mkdir()
    (tmp_path / "evals" / "BASELINE.md").write_text(BASELINE, encoding="utf-8")
    monkeypatch.setattr(
        dc,
        "CLAIMS",
        [("class cards", r" (?:class )?cards\b|\s+fichas\b", lambda: 45), ("Python tests", r" tests\b", lambda: 549)],
    )

    def write(text: str) -> Path:
        path = tmp_path / "README.md"
        path.write_text(text, encoding="utf-8")
        return path

    return write


def test_the_repo_docs_match():
    assert dc.main([]) == 0


@pytest.mark.parametrize(
    ("line", "ok"),
    [
        ("There are 45 class cards.", True),
        ("Hay 45 fichas.", True),
        ("There are 44 cards.", False),
        ("549 tests, all green.", True),
        ("500+ tests", True),
        ("600+ tests", False),
        ("Session 04 class cards", True),  # a session name, not a count
        ("v0.45 cards", True),
    ],
)
def test_prose_counts(docs, line, ok):
    path = docs(line + "\n")
    assert (dc.check_claims([path]) == []) is ok


def test_an_eval_block_is_filled_and_then_checked(docs):
    path = docs('Before\n<!-- bp:baseline traps labels="main baseline, 05 recon" -->\nold\n<!-- /bp:baseline -->\n')
    assert dc.fill_blocks([path], write=False)  # stale
    assert dc.fill_blocks([path], write=True) == []
    text = path.read_text(encoding="utf-8")
    assert "| 2026-11-25 | main baseline | 0/48 |\n| 2026-12-01 | 05 recon | 0/48 |\n<!-- /bp:baseline -->" in text
    assert "| Date | Label | FP |" in text and "old" not in text
    assert dc.fill_blocks([path], write=False) == []
    path.write_text(text.replace("0/48 |\n<!--", "1/48 |\n<!--"), encoding="utf-8")  # edited by hand
    assert dc.fill_blocks([path], write=False)


def test_an_unknown_label_or_suite_is_an_error(docs):
    path = docs('<!-- bp:baseline traps labels="nope" -->\n<!-- /bp:baseline -->\n')
    assert "no row labelled ['nope']" in dc.fill_blocks([path], write=True)[0]
    path = docs('<!-- bp:baseline radar labels="x" -->\n<!-- /bp:baseline -->\n')
    assert "unknown suite" in dc.fill_blocks([path], write=True)[0]


def test_numbers_inside_a_block_are_not_prose_claims(docs):
    path = docs('<!-- bp:baseline judge labels="03 judge" -->\n| 3 cards |\n<!-- /bp:baseline -->\n')
    assert dc.check_claims([path]) == []
