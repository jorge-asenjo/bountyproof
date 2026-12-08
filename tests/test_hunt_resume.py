"""A hunt cut halfway keeps its discovery work on disk, and the skills say how to pick it up (#15)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from bountyproof import workspace

REPO = Path(__file__).resolve().parents[1]


def _text(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", workspace.MODES)
def test_workspace_has_a_dossiers_folder(make_ws, mode):
    readme = make_ws(mode) / "notes" / "dossiers" / "README.md"
    assert readme.is_file()
    assert "_shards.md" in readme.read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_saved_dossiers_are_committed_not_ignored(tmp_path):
    ws = workspace.create(workspace.Engagement("Acme Corp"), tmp_path)
    (ws / "notes" / "dossiers" / "authz.md").write_text("### H\n", encoding="utf-8")
    ignored = subprocess.run(["git", "check-ignore", "-q", "notes/dossiers/authz.md"], cwd=ws)
    assert ignored.returncode == 1


@pytest.mark.parametrize("rel", ["prompts/02-static-analysis.md", "skills/hunt/SKILL.md", "skills/discover/SKILL.md"])
def test_discovery_saves_each_dossier_as_it_arrives(rel):
    text = _text(rel)
    assert "notes/dossiers/_shards.md" in text
    assert "notes/dossiers/<slug>.md" in text


def test_hunt_says_how_to_resume_a_cut_run():
    text = _text("skills/hunt/SKILL.md")
    section = text.split("## Resuming a cut hunt", 1)[1].split("\n## ", 1)[0]
    assert "--resume" in section
    assert "SendMessage" in section
    assert "/bountyproof:hunt" in section
