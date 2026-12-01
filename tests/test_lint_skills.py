"""scripts/lint_skills.py: frontmatter every harness parses, card shape, and Windows-safe I/O."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import lint_skills as lint  # noqa: E402


def skill(tmp_path: Path, front: str, body: str = "Do the thing.\n", folder: str = "demo") -> Path:
    path = tmp_path / folder / "SKILL.md"
    path.parent.mkdir(parents=True)
    path.write_text(f"---\n{front}\n---\n\n{body}", encoding="utf-8")
    return path


def test_the_repo_is_clean():
    assert lint.main() == 0


def test_a_good_skill_passes(tmp_path):
    assert lint.lint_skill(skill(tmp_path, 'description: "Phase 1 - map it: all of it."')) == []


@pytest.mark.parametrize(
    ("front", "error"),
    [
        ("argument-hint: x", "no description"),
        ('description: "' + "x" * 1025 + '"', "1025 characters"),
        ("description: Phase 1: map it", "YAML would misread"),
        ('description: "bad \\q escape"', "doesn't parse"),
        ("description: ok\nname: Other", "folder name"),
        ("description: ok\ncolour: red", "unknown frontmatter key"),
        ("description: ok\ndisable-model-invocation: yes", "true or false"),
        ("description: ok\ndescription: again", "twice"),
    ],
)
def test_bad_skill_frontmatter(tmp_path, front, error):
    errors = lint.lint_skill(skill(tmp_path, front))
    assert any(error in e for e in errors), errors


def test_a_skill_needs_frontmatter_and_a_body(tmp_path):
    path = tmp_path / "x" / "SKILL.md"
    path.parent.mkdir()
    path.write_text("# no frontmatter\n", encoding="utf-8")
    assert "no frontmatter (must start with a --- line)" in lint.lint_skill(path)
    assert "empty body" in lint.lint_skill(skill(tmp_path, "description: ok", body=""))


def test_agent_name_and_tools(tmp_path):
    path = tmp_path / "judge.md"
    path.write_text('---\nname: judge\ndescription: "x"\ntools: Read, Grep\n---\nBody\n', encoding="utf-8")
    assert lint.lint_agent(path) == []
    path.write_text('---\nname: other\ndescription: "x"\ntools: Read, rm -rf\n---\nBody\n', encoding="utf-8")
    errors = lint.lint_agent(path)
    assert "name must be `judge`" in errors and any("rm -rf" in e for e in errors)


def test_a_card_needs_its_sections_and_https(tmp_path):
    good = "# Title\n\n" + "".join(f"## {s}\n\ntext https://hackerone.com/reports/1\n\n" for s in lint.CARD_SECTIONS)
    path = tmp_path / "x.md"
    path.write_text(good, encoding="utf-8")
    assert lint.lint_card(path) == []
    path.write_text(
        good.replace("## Tests\n", "").replace("https://hackerone.com/reports/1", "http://x.example/1"), "utf-8"
    )
    errors = lint.lint_card(path)
    assert any("missing: ['Tests']" in e for e in errors)
    assert any("over http" in e for e in errors)


def test_a_payload_in_code_is_not_a_citation(tmp_path):
    body = "".join(f"## {s}\n\nNone in the set.\n\n" for s in lint.CARD_SECTIONS)
    path = tmp_path / "x.md"
    path.write_text("# T\n\n" + body + "`curl http://169.254.169.254/`\n", encoding="utf-8")
    assert lint.lint_card(path) == []


@pytest.mark.parametrize(
    ("source", "flagged"),
    [
        ("open(p)", True),
        ("open(p, 'w')", True),
        ("open(p, 'rb')", False),
        ("open(p, encoding='utf-8')", False),
        ("open(p, 'r', -1, 'utf-8')", False),
        ("Path(p).open()", True),
        ("Path(p).open('wb')", False),
        ("opener.open(request, timeout=3)", False),
        ("os.open(p, 0)", False),
        ("tarfile.open(fileobj=f)", False),
        ("p.read_text()", True),
        ("p.read_text('utf-8')", False),
        ("p.write_text(s)", True),
        ("p.write_text(s, 'utf-8')", False),
        ("p.write_text(s, encoding='utf-8')", False),
        ("subprocess.run(cmd, text=True)", True),
        ("subprocess.run(cmd, text=True, encoding='utf-8')", False),
        ("subprocess.run(cmd, capture_output=True)", False),
        ("subprocess.check_output(cmd, universal_newlines=True)", True),
        ("p.read_text(**kw)", False),
    ],
)
def test_python_text_io_needs_an_encoding(source, flagged):
    assert bool(lint.python_io_errors(source)) is flagged


def test_hooks_must_run_files_that_exist(tmp_path):
    path = tmp_path / "hooks.json"
    path.write_text(
        '{"hooks": {"X": [{"hooks": [{"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/hooks/nope.mjs"]}]}]}}',
        "utf-8",
    )
    assert lint.lint_hooks(path) == ["X: runs hooks/nope.mjs, which doesn't exist"]
