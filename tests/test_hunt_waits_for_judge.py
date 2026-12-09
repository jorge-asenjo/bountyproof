"""A headless hunt waits for the judge before it ends.

On 9-Dec a trap hunt ended with the judge still running: `claude -p` stops background agents
10 minutes after the last turn, and the judge took 24. The workspace now lifts that ceiling and the
hunt skill says to wait for every verdict.
"""

import json
from pathlib import Path

import pytest

from bountyproof import workspace

REPO = Path(__file__).resolve().parents[1]
CEILING = "CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS"


def test_template_waits_for_background_agents():
    settings = json.loads((REPO / "template" / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings["env"][CEILING] == "0"


@pytest.mark.parametrize("mode", workspace.MODES)
def test_every_new_workspace_gets_the_setting(make_ws, mode):
    settings = json.loads((make_ws(mode) / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings["env"][CEILING] == "0"
    assert "PreToolUse" in settings["hooks"]  # the scope guard is still wired


def test_hunt_skill_waits_for_every_verdict():
    text = (REPO / "skills" / "hunt" / "SKILL.md").read_text(encoding="utf-8")
    judge_step = text.split("8. **Judge**", 1)[1].split("\n## ", 1)[0]
    assert "foreground" in judge_step
    assert "verdict for every finding" in judge_step
    assert CEILING in text
