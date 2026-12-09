"""scripts/check_versions.py: package, plugin, changelog and tag state one version."""

import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_versions  # noqa: E402


def _repo(tmp_path, package="0.2.1", plugin="0.2.1", changelog="0.2.1", market=None):
    (tmp_path / "src" / "bountyproof").mkdir(parents=True)
    (tmp_path / "src" / "bountyproof" / "__init__.py").write_text(f'__version__ = "{package}"\n', encoding="utf-8")
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(json.dumps({"version": plugin}), encoding="utf-8")
    entry = {"name": "bountyproof", **({"version": market} if market else {})}
    (tmp_path / ".claude-plugin" / "marketplace.json").write_text(json.dumps({"plugins": [entry]}), encoding="utf-8")
    text = f"# Changelog\n\n## {changelog} (2026-12-09)\n\n- x\n\n## 0.2.0 (2026-12-02)\n"
    (tmp_path / "CHANGELOG.md").write_text(text, encoding="utf-8")
    return tmp_path


def test_the_repo_agrees_with_itself():
    assert check_versions.check(check_versions.stated()) == []


def test_matching_versions(tmp_path):
    found = check_versions.stated(_repo(tmp_path, market="0.2.1"))
    assert len(found) == 4 and check_versions.check(found) == []


@pytest.mark.parametrize(
    ("kw", "where"),
    [
        ({"plugin": "0.2.0"}, ".claude-plugin/plugin.json"),
        ({"changelog": "0.2.0"}, "CHANGELOG.md"),
        ({"market": "0.1.0"}, "marketplace.json"),
    ],
)
def test_a_version_left_behind_is_caught(tmp_path, kw, where):
    (error,) = check_versions.check(check_versions.stated(_repo(tmp_path, **kw)))
    assert where in error and "the package is 0.2.1" in error


def test_tag_and_installed_wheel(tmp_path, monkeypatch, capsys):
    assert check_versions.main(["--tag", "v" + check_versions.stated()["src/bountyproof/__init__.py"]]) == 0
    assert check_versions.main(["--tag", "v9.9.9"]) == 1
    assert "the release tag: 9.9.9" in capsys.readouterr().out
    monkeypatch.setattr(check_versions, "installed", lambda exe: "0.0.1")
    assert check_versions.main(["--installed", "bountyproof"]) == 1


@pytest.mark.skipif(shutil.which("bountyproof") is None, reason="bountyproof not installed")
def test_installed_reads_the_version_flag():
    assert check_versions.installed(shutil.which("bountyproof"))
