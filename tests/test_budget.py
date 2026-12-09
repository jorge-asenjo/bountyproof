"""`bountyproof estimate` and the hunt budget (#16): the cost of discovery is shown before it starts."""

import json

import pytest

from bountyproof import budget, cli


def _source(ws, files):
    for rel, text in files.items():
        path = ws / "source" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def test_new_workspace_has_the_default_budget(make_ws):
    plan = budget.read_budget(make_ws("whitebox"))
    assert (plan.model, plan.shards, plan.source) == ("inherit", 4, "STRATEGY.md")


def test_budget_reads_strategy_and_ignores_bad_values(tmp_path):
    strategy = "## Hunt budget\n- Discoverer model: `haiku`\n- Max shards: 2\n"
    (tmp_path / "STRATEGY.md").write_text(strategy, encoding="utf-8")
    assert budget.read_budget(tmp_path) == budget.Budget("haiku", 2, "STRATEGY.md")
    (tmp_path / "STRATEGY.md").write_text("- Discoverer model: gpt\n- Max shards: 40\n", encoding="utf-8")
    assert budget.read_budget(tmp_path) == budget.Budget()
    (tmp_path / "STRATEGY.md").unlink()
    assert budget.read_budget(tmp_path) == budget.Budget()


def test_measure_skips_dependencies_build_output_binaries_and_huge_files(tmp_path):
    _source(
        tmp_path,
        {
            "app/src/Main.java": "class Main {\n}\n",
            "app/web/app.ts": "export const x = 1",  # no final newline: still one line
            "app/README.md": "not code\n",
            "app/node_modules/lib/index.js": "x\n" * 100,
            "app/target/Gen.java": "x\n" * 100,
            "app/.git/config": "x\n",
        },
    )
    (tmp_path / "source" / "app" / "blob.json").write_bytes(b"\0binary")
    (tmp_path / "source" / "app" / "data.json").write_text("x" * (budget.MAX_FILE + 1), encoding="utf-8")
    size = budget.measure(tmp_path / "source")
    assert (size.files, size.lines, size.skipped_large) == (2, 3, 1)
    assert size.bytes == len("class Main {\n}\n") + len("export const x = 1")


@pytest.mark.parametrize(("tokens", "name"), [(0, "small"), (49_999, "small"), (50_000, "medium"), (470_000, "large")])
def test_bands(tokens, name):
    assert budget.band(tokens)[0] == name


def test_estimate_whitebox_large_says_how_to_spend_less(make_ws):
    ws = make_ws("whitebox")
    _source(ws, {f"app/Big{i}.java": "// " + "x" * 400_000 + "\n" for i in range(5)})
    est = budget.estimate(ws, budget.Budget("opus", 5))
    assert est["mode"] == "whitebox" and est["band"] == "large" and est["tokens_per_shard"] == est["tokens"] // 5
    text = budget.render(est)
    assert "at most 5 shard(s), discoverers on opus" in text and "To spend less" in text and "Reference" in text


def test_estimate_small_and_blackbox(make_ws):
    ws = make_ws("whitebox")
    _source(ws, {"app/a.py": "print(1)\n"})
    small = budget.render(budget.estimate(ws, budget.Budget()))
    assert "small" in small and "To spend less" not in small
    black = budget.estimate(make_ws("blackbox", "ywh"), budget.Budget(model="inherit"))
    assert black["mode"] == "blackbox"
    assert "black-box" in budget.render(black) and "the session's model" in budget.render(black)


def test_cli_estimate_overrides_and_json(make_ws, capsys):
    ws = make_ws("whitebox")
    _source(ws, {"app/a.py": "print(1)\n"})
    assert cli.main(["estimate", str(ws), "--shards", "2", "--model", "haiku", "--json"]) == 0
    est = json.loads(capsys.readouterr().out)
    assert (est["shards"], est["model"], est["budget_from"], est["files"]) == (2, "haiku", "the command line", 1)
    with pytest.raises(SystemExit):
        cli.main(["estimate", str(ws), "--shards", "9"])


def test_discoverer_keeps_the_session_model_by_default():
    # Sonnet as the default discoverer let more look-alikes through in the discover evals (6/9 vs 8/9 on
    # Opus), so it didn't go in: the agent sets no model and the budget says inherit.
    from pathlib import Path

    head = (Path(__file__).resolve().parents[1] / "agents" / "discoverer.md").read_text(encoding="utf-8")
    assert "model:" not in head.split("\n---\n", 1)[0]
