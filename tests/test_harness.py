"""bountyproof install: the class cards as Agent Skills for other harnesses."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

from bountyproof import cli, harness

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import lint_skills  # noqa: E402

REFERENCE = ROOT / "reference"


@pytest.fixture(scope="module")
def skills() -> dict[str, dict[str, str]]:
    return harness.render(REFERENCE)


def test_one_skill_per_card_plus_the_index(skills):
    cards = {p.stem for p in (REFERENCE / "classes").glob("*.md") if not p.name.startswith("_")}
    assert set(skills) == {harness.PREFIX + c for c in cards} | {harness.INDEX}


def test_every_skill_passes_the_strictest_frontmatter_rules(skills, tmp_path):
    for name, files in skills.items():
        path = tmp_path / name / "SKILL.md"
        path.parent.mkdir()
        path.write_text(files["SKILL.md"], encoding="utf-8")
        assert lint_skills.lint_skill(path) == [], name
        fields, errors, _ = lint_skills.frontmatter(files["SKILL.md"])
        assert set(fields) == {"name", "description"} and len(fields["description"]) <= 1024


def test_links_point_at_skills_and_files_that_are_exported(skills):
    for name, files in skills.items():
        for target in re.findall(r"\.\./(bountyproof-[a-z0-9-]+)/([A-Za-z0-9.-]+\.md)", files["SKILL.md"]):
            assert target[0] in skills and target[1] in skills[target[0]], (name, target)
        assert "`../vuln-class-gotchas.md`" not in files["SKILL.md"]
        assert "](idor.md)" not in files["SKILL.md"]


def test_descriptions_carry_the_index_signals(skills):
    assert "/graphql" in skills["bountyproof-graphql"]["SKILL.md"].split("---")[1]


def test_install_replaces_only_its_own_folders(tmp_path):
    target = tmp_path / "skills"
    (target / "bountyproof-idor").mkdir(parents=True)  # someone else's folder with our name
    (target / "bountyproof-idor" / "SKILL.md").write_text("mine", encoding="utf-8")
    (target / "unrelated").mkdir()
    stale = target / "bountyproof-retired-class"
    stale.mkdir()
    (stale / harness.MARKER).write_text("", encoding="utf-8")

    result = harness.install(target, reference=REFERENCE)
    assert result.skipped == ["bountyproof-idor"] and result.removed == ["bountyproof-retired-class"]
    assert (target / "bountyproof-idor" / "SKILL.md").read_text(encoding="utf-8") == "mine"
    assert (target / "unrelated").is_dir() and not stale.exists()
    assert (target / "bountyproof-ssrf" / harness.MARKER).is_file()

    again = harness.install(target, reference=REFERENCE)  # idempotent
    assert again.written == result.written and not again.removed

    gone = harness.uninstall(target)
    assert "bountyproof-ssrf" in gone.removed and "bountyproof-idor" not in gone.removed
    assert sorted(p.name for p in target.iterdir()) == ["bountyproof-idor", "unrelated"]


def test_dry_run_changes_nothing(tmp_path):
    result = harness.install(tmp_path / "skills", dry_run=True, reference=REFERENCE)
    assert len(result.written) == 46 and not (tmp_path / "skills").exists()


def test_cli_exports_to_each_harness_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    assert cli.main(["install", "--harness", "codex", "--harness", "opencode", "--harness", "gemini"]) == 0
    for rel in (".agents/skills", ".config/opencode/skills", ".gemini/skills"):
        assert (tmp_path / rel / "bountyproof-idor" / "SKILL.md").is_file(), rel
    out = capsys.readouterr().out
    assert out.count("nothing keeps your requests in scope but you") == 3


def test_cli_needs_a_target(capsys):
    assert cli.main(["install"]) == 1
    assert "--harness" in capsys.readouterr().err
