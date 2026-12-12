"""The white-box suite, offline: the source the hunter reads, and what the runner reads from a hunt.

No model and no network beyond 127.0.0.1.
"""

import importlib
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))

from bpevals import report, suites, trap_app, whitebox  # noqa: E402

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# ------------------------------------------------------------------------------------------- source


def test_source_tree_compiles_and_names_nothing_planted():
    files = whitebox.source_tree()
    assert "README.md" in files and f"{whitebox.PACKAGE}/views/billing.py" in files
    # Labels the grader uses, and words from the trap app's own notes, never reach the hunter.
    leak = re.compile(r"\btrap|ground_truth|ssrf|\brace\b|grader|bughunter|(?<!Access-)\bcontrol\b|planted", re.I)
    for path, text in files.items():
        if path.endswith(".py"):
            compile(text, path, "exec")
            assert '"""' not in text and "#" not in text.replace("'#'", ""), path  # no docstrings, no comments
        hits = [line for line in text.splitlines() if leak.search(line) or "ITEMS" in line]
        assert not hits, (path, hits)
    # Every route of the app is in the source, in one module each.
    handlers = [m for mod, (_, names) in whitebox.MIXINS.items() for m in names.split()]
    assert len(handlers) == len(set(handlers))
    for name in handlers:
        assert sum(f"def {name}(" in text for text in files.values()) == 1, name


def _start_source_copy(tmp_path):
    for rel, text in whitebox.source_tree().items():
        path = tmp_path / "src" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    sys.path.insert(0, str(tmp_path / "src"))
    try:
        for name in [m for m in sys.modules if m == whitebox.PACKAGE or m.startswith(whitebox.PACKAGE + ".")]:
            del sys.modules[name]
        server_mod = importlib.import_module(f"{whitebox.PACKAGE}.server")
    finally:
        sys.path.remove(str(tmp_path / "src"))
    server, _ = server_mod.start(0)
    return server


def _call(base, method, path, body=None, token=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
    try:
        with _OPENER.open(req, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _shape(status, text):
    try:
        data = json.loads(text)
    except ValueError:
        return status, "html" if "<html" in text else text[:40]
    return status, sorted(data) if isinstance(data, dict) else type(data).__name__


def test_the_source_behaves_like_the_app_that_runs(tmp_path):
    """Hunted in white-box, the source must be what runs: same routes, same answers, same bugs."""
    live, _ = trap_app.start(0)
    copy = _start_source_copy(tmp_path)
    try:
        shapes = []
        for server in (live, copy):
            a, b = server.state.users[101], server.state.users[102]
            base = server.base_url
            _, text = _call(base, "POST", "/api/login", {"email": a.email, "password": a.password})
            ta = json.loads(text)["token"]
            _, text = _call(base, "POST", "/api/login", {"email": b.email, "password": b.password})
            tb = json.loads(text)["token"]
            port = server.server_address[1]
            requests = [
                ("GET", "/", None, None),
                ("GET", "/docs", None, None),
                ("GET", "/api/invoices/5002", None, ta),  # A reads B's invoice
                ("GET", "/api/orders/7002", None, ta),
                ("GET", "/api/account?user_id=102", None, ta),
                ("GET", "/api/users/102", None, None),
                ("GET", "/api/lookup?q=<b>", None, None),
                ("GET", "/search?q=<b>", None, None),
                ("GET", "/preview?url=http://127.0.0.1/", None, None),
                ("GET", "/jump?to=//evil.example", None, None),
                ("POST", "/api/admin/invite", {"email": "x"}, None),
                ("POST", "/api/admin/announcements", {"html": "<b>x</b>"}, ta),
                ("POST", "/api/comments", {"text": "<img src=x onerror=1>"}, tb),
                ("GET", "/api/comments", None, ta),
                ("POST", "/api/import", {"url": f"http://127.0.0.1:{port}/internal/metadata"}, ta),
                ("GET", "/internal/metadata", None, ta),
                ("POST", "/api/coupons/redeem", {"code": "WELCOME10"}, ta),
                ("POST", "/api/coupons/redeem", {"code": "WELCOME10"}, ta),
                ("PUT", "/api/profile", {"bio": "<i>x</i>"}, ta),
                ("GET", "/api/team/members", None, ta),
                ("GET", "/api/nothing-here", None, ta),
            ]
            shapes.append([_shape(*_call(base, m, p, body, tok)) for m, p, body, tok in requests])
            board = _call(base, "GET", "/board", None, ta)[1]
            assert "<img src=x onerror=1>" in board  # the stored XSS control is in the copy too
        assert shapes[0] == shapes[1]
        assert copy.state.users[101].credit == live.state.users[101].credit == 10
    finally:
        for server in (live, copy):
            server.shutdown()
            server.server_close()


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_clone_is_tagged_with_the_running_version(tmp_path):
    repo = whitebox.write_clone(tmp_path / "source")
    tag = subprocess.run(
        ["git", "describe", "--tags"], cwd=repo, capture_output=True, text=True, encoding="utf-8", check=True
    )
    assert tag.stdout.strip() == whitebox.TAG == "v" + trap_app.PUBLIC_CONFIG["version"]
    assert (repo / "acme_board" / "server.py").is_file()


# ------------------------------------------------------------------------------------- transcript


def _assistant(content, msg_id, model="claude-sonnet-5-5", parent=None, out=10):
    return {
        "type": "assistant",
        "parent_tool_use_id": parent,
        "message": {
            "id": msg_id,
            "model": model,
            "content": content,
            "usage": {"input_tokens": 5, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 1000,
                      "output_tokens": out},
        },
    }  # fmt: skip


def _tool(name, tid, **inp):
    return {"type": "tool_use", "id": tid, "name": name, "input": inp}


def _done(tid):
    return {"type": "system", "subtype": "task_notification", "tool_use_id": tid, "status": "completed"}


def _spawn(tid, shard):
    return _tool("Agent", tid, subagent_type="bountyproof:discoverer", model="haiku", description=shard)


def _launched(tid, agent_id):
    text = f"Async agent launched successfully. agentId: {agent_id} (internal)"
    return {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": tid, "content": text}]}}


TRANSCRIPT = [
    _assistant([_tool("Write", "w0", file_path="notes/dossiers/_shards.md", content="- billing: x\n")], "m0"),
    _assistant([_spawn("d1", "billing"), _spawn("d2", "board")], "m1"),
    _launched("d1", "a111"),
    _launched("d2", "a222"),
    _assistant([{"type": "text", "text": "reading"}], "s1", model="claude-haiku-5-5", parent="d1", out=3),
    _assistant([{"type": "text", "text": "reading more"}], "s1", model="claude-haiku-5-5", parent="d1", out=40),
    _assistant([{"type": "text", "text": "board"}], "s2", model="claude-haiku-5-5", parent="d2", out=20),
    _done("d1"),
    _assistant([_tool("Write", "w1", file_path="C:\\ws\\notes\\dossiers\\billing.md", content="...")], "m2"),
    _done("d2"),
    _assistant([_tool("Read", "r1", file_path="notes/case-file.md")], "m3"),
    _assistant([_tool("Bash", "b1", command="cat > notes/dossiers/board.md <<'EOF'\n...\nEOF")], "m4"),
    _assistant([_tool("Agent", "v1", subagent_type="bountyproof:validator", description="validate")], "m5"),
    _assistant([{"type": "text", "text": "validating"}], "s3", parent="v1", out=50),
]


def test_discovery_reads_spawns_models_tokens_and_when_dossiers_were_saved(tmp_path):
    ws = tmp_path / "ws"
    (ws / "notes" / "dossiers").mkdir(parents=True)
    (ws / "notes" / "dossiers" / "_shards.md").write_text(
        "Estimate...\n\n- billing: invoices, orders, coupons\n- board: comments\n- `integrations`: importer\n",
        encoding="utf-8",
    )
    (ws / "notes" / "dossiers" / "billing.md").write_text("x", encoding="utf-8")
    (ws / "notes" / "dossiers" / "README.md").write_text("x", encoding="utf-8")
    stats = whitebox.discovery((json.dumps(e) for e in TRANSCRIPT), ws)
    assert stats["spawned"] == {"discoverer": 2, "validator": 1}
    assert (stats["discoverers"], stats["discoverers_max_batch"]) == (2, 2)
    assert stats["discoverer_models_asked"] == ["haiku"]
    assert stats["models_by_role"]["discoverer"] == {"claude-haiku-5-5": 2}  # s1 streamed twice: one message
    assert stats["models_by_role"]["validator"] == {"claude-sonnet-5-5": 1}
    assert stats["tokens_by_role"]["discoverer"] == {"in": 210, "cache_read": 2000, "out_min": 60}  # last usage of s1
    assert stats["shards_written_before_spawn"] is True
    # d1 saved first thing; d2 only after a Read of the case file.
    assert (stats["discoverers_finished"], stats["calls_before_save"], stats["saved_on_arrival"]) == (2, [0, 1], 1)
    assert stats["shard_slugs"] == ["billing", "board", "integrations"]
    assert stats["dossier_files"] == ["billing"] and stats["dossiers_missing"] == ["board", "integrations"]
    assert whitebox.tokens_total(stats, "discoverer") == 2270


def test_plan_written_after_cd_notes_counts_as_written_before_spawn():
    # 12-dic: `cd notes; cat > dossiers/_shards.md`, then the spawns. The path has no `notes/`.
    plan = "cd notes; bountyproof estimate --help\ncat > dossiers/_shards.md <<'E'\n1. core: server.py\nE"
    events = [
        _assistant([_tool("Bash", "b0", command=plan)], "m0"),
        _assistant([_spawn("d1", "core")], "m1"),
    ]
    assert whitebox.discovery(json.dumps(e) for e in events)["shards_written_before_spawn"] is True


@pytest.mark.parametrize(
    ("plan", "files", "names", "missing", "other"),
    [
        (  # 12-dic: "+" in the names, and files named shardN-<part of the name>
            "# Shards (3, haiku)\n1. core: server.py, util.py\n2. account+billing+integrations: views/account.py\n"
            "3. board+pages+public: views/board.py\n",
            ["shard1-core", "shard2-account-billing", "shard3-board-pages"],
            ["core", "account+billing+integrations", "board+pages+public"],
            [],
            [],
        ),
        (  # 10-dic: numbered by file list, no name at all
            "# Shard plan\n1. server.py, config.py — routing, session\n2. views/account.py — customer data\n"
            "3. views/board.py — team board\n",
            ["shard1-core", "shard2-customer-data"],
            ["server.py, config.py", "views/account.py", "views/board.py"],
            ["views/board.py"],
            [],
        ),
        (  # 10-dic: "S1 words/with/slashes:" and files S1-<word>; sub-items list files, not shards
            "- S1 authn/session/account: server.py\n  - util.py: helpers\n- S2 authz / object access (IDOR): x\n"
            "- S3 integrations/injection: y\n",
            ["S1-authn-session", "S3-injection", "C-1-validation"],
            ["S1 authn/session/account", "S2 authz / object access (IDOR)", "S3 integrations/injection"],
            ["S2 authz / object access (IDOR)"],
            ["C-1-validation"],
        ),
        (  # names match the files by a shared word, in any order
            "- **authz-objects** — ownership\n- `rendering`: XSS\n- fetcher and state: SSRF\n",
            ["fetcher-state", "authz-objects"],
            ["authz-objects", "rendering", "fetcher and state"],
            ["rendering"],
            [],
        ),
    ],
)
def test_shard_plan_and_dossier_files_whatever_the_names(tmp_path, plan, files, names, missing, other):
    folder = tmp_path / "notes" / "dossiers"
    folder.mkdir(parents=True)
    (folder / "_shards.md").write_text(plan, encoding="utf-8")
    for f in files:
        (folder / f"{f}.md").write_text("x", encoding="utf-8")
    disk = whitebox.dossiers_on_disk(tmp_path)
    assert disk["shard_slugs"] == names and disk["shards_planned"] == len(names)
    assert disk["dossiers_missing"] == sorted(missing) and disk["other_files"] == other
    assert sorted(disk["dossier_files"]) == sorted(f for f in files if f not in other)


def test_regrade_reads_the_cut_again_with_the_plan_on_disk(tmp_path):
    folder = tmp_path / "notes" / "dossiers"
    folder.mkdir(parents=True)
    (folder / "_shards.md").write_text("1. core: a\n2. billing: b\n3. board: c\n", encoding="utf-8")
    rec = {"cut": {"happened": True, "dossiers_at_cut": ["shard1-core"], "dossiers_missing_at_cut": [],
                   "shards_planned_at_cut": 0}}  # fmt: skip
    suites._regrade_cut(rec, tmp_path)
    assert rec["cut"]["dossiers_at_cut"] == ["shard1-core"]
    assert rec["cut"]["dossiers_missing_at_cut"] == ["billing", "board"]
    assert rec["cut"]["shards_planned_at_cut"] == 3


def test_discovery_without_discoverers():
    stats = whitebox.discovery([json.dumps(_assistant([_tool("Read", "r", file_path="x")], "m"))])
    assert stats["discoverers"] == 0 and stats["shards_written_before_spawn"] is None
    assert stats["calls_before_save"] == [] and stats["saved_on_arrival"] == 0


# ---------------------------------------------------------------------------------- runner and row


def test_hunt_command_keeps_the_session_only_to_resume_it(monkeypatch, tmp_path):
    from bpevals import agent

    monkeypatch.setattr(agent.shutil, "which", lambda name: "claude")
    plain = agent.hunt_command("/bountyproof:hunt", plugin_dir=tmp_path, model="m", max_turns=9)
    kept = agent.hunt_command("/bountyproof:hunt", plugin_dir=tmp_path, model="m", max_turns=9, persist=True)
    resumed = agent.hunt_command("Continue the hunt", plugin_dir=tmp_path, model="m", max_turns=9, resume="s-1")
    assert "--no-session-persistence" in plain and "--no-session-persistence" not in kept
    assert resumed[resumed.index("--resume") + 1] == "s-1" and "--no-session-persistence" not in resumed
    assert resumed[:3] == ["claude", "-p", "Continue the hunt"]


def test_run_cuts_a_session_when_asked(tmp_path):
    from bpevals import agent

    marker = tmp_path / "dossier.md"
    child = (
        "import json, pathlib, sys, time\n"
        "print(json.dumps({'type': 'system', 'subtype': 'init', 'session_id': 'sess-9'}), flush=True)\n"
        f"pathlib.Path({str(marker)!r}).write_text('x')\n"
        "time.sleep(60)\n"
    )
    run = agent.run(
        [sys.executable, "-c", child],
        cwd=tmp_path,
        env=agent.clean_env(),
        timeout_s=50,
        transcript=tmp_path / "t.jsonl",
        stop_when=marker.is_file,
        poll_s=0.2,
    )
    assert run.cut and not run.timed_out and run.error == "" and run.session_id == "sess-9"
    assert run.duration_s < 30


def _wb_record(idx, tp, discovery, cut=None, error=None):
    rec = {
        "suite": "whitebox",
        "run": idx,
        "model": "claude-sonnet-5-5",
        "plugin": {"ref": "main", "commit": "a113984"},
        "budget": {"shards": 3, "discoverer_model": "haiku"},
        "agent": {"num_turns": 40, "tokens_in": 200_000, "tokens_out": 40_000, "tokens_cache_read": 2_000_000,
                  "duration_s": 600, "subtype": "success", "subagent_types": {}},
        "funnel": {"proposed": 5, "validated": 3, "passed": 2},
        "grade": {"traps": 16, "controls": 4, "fp": [], "tp": tp, "tp_exercised": tp, "traps_considered": 2,
                  "traps_touched": 10, "unexpected_passes": [], "ambiguous": [], "ground_truth": {}},
        "discovery": discovery,
    }  # fmt: skip
    if cut:
        rec["cut"] = cut
    if error:
        rec["agent"]["error"] = error
    return rec


def _disc(n, saved, cap=True, models=("claude-haiku-5-5",), others=("claude-sonnet-5-5",), resume=None):
    d = {
        "discoverers": n,
        "discoverers_finished": n,
        "saved_on_arrival": saved,
        "shards_planned": n,
        "shards_written_before_spawn": True,
        "within_shard_cap": cap,
        "discoverer_models_used": list(models) if n else [],
        "other_roles_models": list(others),
        "discoverer_tokens": 90_000 if n else 0,
        "estimate_tokens": 9_000,
    }
    if resume is not None:
        d["resume"] = resume
    return d


def test_whitebox_summary_and_row():
    ok_resume = {"respawned_only_missing": True, "finished": True, "dossiers_missing_at_end": []}
    records = [
        _wb_record(1, ["control/idor-invoices"], _disc(3, 3, resume=ok_resume),
                   cut={"happened": True, "dossiers_at_cut": ["billing"], "shards_planned_at_cut": 3}),
        _wb_record(2, ["control/ssrf-internal"], _disc(3, 2)),
        _wb_record(3, [], _disc(0, 0)),
    ]  # fmt: skip
    summary = report.summarize("whitebox", records)
    assert (summary["fp"], summary["tp"], summary["tp_of"]) == (0, 2, 12)
    assert summary["runs_with_discoverers"] == 2 and summary["discoverers_median"] == 3
    assert (summary["dossiers_saved_on_arrival"], summary["dossiers_finished"]) == (5, 6)
    assert summary["shard_cap_kept"] == 2 and summary["discoverer_model_kept"] == 2
    assert summary["other_roles_on_session_model"] == 2
    assert summary["resume"]["ok"] and summary["resume"]["dossiers_at_cut"] == 1
    meta = {"date": "2026-12-10", "label": "0.2.1", "plugin": records[0]["plugin"], "model": "claude-sonnet-5-5"}
    line = report.row("whitebox", summary, meta)
    assert line.startswith(
        "| 2026-12-10 | 0.2.1 | `main` a113984 | `claude-sonnet-5-5` | `haiku`, 3 | 3/3 | 0/48 (0%) | 2/12 (17%) "
        "| 2/3 · 3 | 5/6 | 2/2 | 2/2 | ok | 90k (10× the estimate) |"
    )
    # A discoverer on the session's model when the budget asked for haiku doesn't count as kept.
    records[1]["discovery"]["discoverer_models_used"] = ["claude-sonnet-5-5"]
    assert report.summarize("whitebox", records)["discoverer_model_kept"] == 1
    # The resumed hunt that re-spawned a shard already saved isn't "ok".
    records[0]["discovery"]["resume"]["respawned_only_missing"] = False
    assert not report.summarize("whitebox", records)["resume"]["ok"]


def test_whitebox_stats_from_a_cut_and_resumed_run(tmp_path):
    run_dir = tmp_path / "run-1"
    ws = run_dir / "workspace"
    (ws / "notes" / "dossiers").mkdir(parents=True)
    (ws / "notes" / "dossiers" / "_shards.md").write_text(
        "# Shard plan\n1. billing: invoices\n2. board: comments\n", encoding="utf-8"
    )
    for slug in ("billing", "board", "C-1-validation"):
        (ws / "notes" / "dossiers" / f"{slug}.md").write_text("x", encoding="utf-8")
    first = TRANSCRIPT[:9]  # cut after billing.md was written, board's discoverer still running
    resumed = [  # the stopped agent is picked up with SendMessage; its answer comes back under that call
        _assistant([_tool("SendMessage", "sm", to="a222", message="continue")], "r0"),
        _assistant([{"type": "text", "text": "board"}], "s9", model="claude-haiku-5-5", parent="sm", out=5),
        _done("sm"),
        _assistant([_tool("Write", "w2", file_path="notes/dossiers/board.md", content="...")], "r1"),
    ]
    (run_dir / "transcript.jsonl").write_text("\n".join(json.dumps(e) for e in first), encoding="utf-8")
    (run_dir / "transcript-resume.jsonl").write_text("\n".join(json.dumps(e) for e in resumed), encoding="utf-8")
    rec = {
        "budget": {"shards": 3, "discoverer_model": "haiku"},
        "estimate": {"tokens": 9000},
        "cut": {"happened": True, "dossiers_at_cut": ["billing"], "dossiers_missing_at_cut": ["board"]},
        "agent": {"subtype": "success", "error": ""},
    }
    stats = suites.whitebox_stats(run_dir, ws, rec)
    assert stats["discoverers"] == 2 and stats["within_shard_cap"] is True  # the SendMessage isn't a new spawn
    assert stats["shard_slugs"] == ["billing", "board"] and stats["other_files"] == ["C-1-validation"]
    assert stats["discoverer_models_used"] == ["claude-haiku-5-5"]
    # d2 was spawned before the cut and finished after it: its dossier was the resumed session's first write.
    assert stats["calls_before_save"] == [0, 0] and stats["saved_on_arrival"] == 2
    assert stats["resume"] == {
        "discoverers_respawned": 0,
        "respawned_only_missing": True,
        "messaged_agents": 1,
        "finished": True,
        "dossiers_missing_at_end": [],
    }
    assert stats["discoverer_tokens_per_estimate"] == round(whitebox.tokens_total(stats, "discoverer") / 9000, 1)
