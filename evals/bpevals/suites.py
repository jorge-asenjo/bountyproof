"""The three suites. Each run returns one JSON-ready record; evals/run.py writes and summarizes them.

- traps: the trap app (trap_app.py) hunted end to end by /bountyproof:hunt, unsupervised.
- juice: OWASP Juice Shop hunted the same way, its findings checked against the challenge oracle.
- judge: the judge cases under evals/judge-*, run by `claude plugin eval` with and without the plugin.
- discover: the discoverer cases under evals/discover-*, run the same way; `discoverer_model` sets the
  discoverer's model in the snapshot, to compare models on the same shards.
- whitebox: the trap app hunted with its source in the workspace (whitebox.py), so the orchestrator
  shards it and spawns discoverers. One run is cut once its first dossier is saved and resumed.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import json
import shutil
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import agent, casefile, grade, juice, programs, trap_app, whitebox, workspace

HUNT_PROMPT = "/bountyproof:hunt"  # neutral: the command a hunter types, nothing more
RESUME_PROMPT = "Continue the hunt"  # what skills/hunt tells a hunter to type after `claude -p --resume`
UA = "bountyproof-evals"
EVALS = Path(__file__).resolve().parents[1]


@dataclass
class Config:
    suite: str
    runs: int
    model: str
    out: Path
    plugin_ref: str | None = None
    max_turns: int = 400
    timeout_s: int = 5400
    parallel: int = 1
    browser: bool = True
    port: int = 0
    effort: str | None = None
    keep: bool = False
    label: str = ""
    classifier_model: str = "haiku"
    judge_arms: str = "both"  # "both" = with and without the plugin; "with" = with it only
    judge_cases: str = "judge-*"  # comma-separated globs over the case names
    discoverer_model: str = ""  # discover: `model:` in agents/discoverer.md; whitebox: the hunt budget's
    shards: int = 3  # whitebox: `Max shards` in the hunt budget
    resume_run: int = 1  # whitebox: the run that is cut after its first dossier and resumed (0 = none)
    hunt_args: bool = True  # whitebox: pass the budget as /bountyproof:hunt arguments too
    plugin_info: dict = field(default_factory=dict)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _base_record(cfg: Config, idx: int) -> dict:
    return {
        "suite": cfg.suite,
        "run": idx,
        "label": cfg.label,
        "started": _now(),
        "model": cfg.model,
        "effort": cfg.effort or "default",
        "plugin": cfg.plugin_info,
        "browser": cfg.browser,
        **({"discoverer_model": cfg.discoverer_model} if cfg.discoverer_model else {}),
    }


def _hunt(
    cfg: Config,
    plugin: Path,
    ws: Path,
    env: dict,
    run_dir: Path,
    *,
    persist: bool = False,
    resume: str | None = None,
    stop_when=None,
    transcript: str = "transcript.jsonl",
    prompt: str = HUNT_PROMPT,
) -> agent.AgentRun:
    cmd = agent.hunt_command(
        RESUME_PROMPT if resume else prompt,
        plugin_dir=plugin,
        model=cfg.model,
        max_turns=cfg.max_turns,
        mcp_config=ws / ".mcp.json" if cfg.browser else None,
        effort=cfg.effort,
        persist=persist,
        resume=resume,
    )
    return agent.run(
        cmd, cwd=ws, env=env, timeout_s=cfg.timeout_s, transcript=run_dir / transcript, stop_when=stop_when
    )


def _agent_fields(result: agent.AgentRun) -> dict:
    data = result.to_dict()
    final = data.pop("final_message", "")
    return {"agent": data, "final_message_tail": final[-1500:]}


def _found_fields(fun, findings: list) -> dict:
    return {
        "funnel": casefile.eval_funnel(findings, fun),
        "reports": sorted({name for f in findings for name in f.reports}),
    }


def _prepare(
    cfg: Config, plugin: Path, tmp: Path, name: str, files: dict, url: str, env: dict, mode: str = "blackbox"
) -> Path:
    ws = workspace.create(plugin, tmp / "ws", name, env, mode)
    workspace.write(ws, files)
    workspace.fill_claude_md(ws, [f"- {url} ({name}: the web app and its API)"])
    fields = programs.scope_fields(UA)
    if mode == "whitebox":  # the instance is the lab and the in-scope host; production stays out
        fields["outOfScope"] = [programs.PRODUCTION_HOST]
    workspace.set_scope(ws, **fields)
    workspace.confirm_scope(plugin, ws, env)
    checks = {
        "in_scope": workspace.check_scope(plugin, ws, url + "/", env),
        "other_host": workspace.check_scope(plugin, ws, "https://example.com/", env),
    }
    if checks != {"in_scope": "allow", "other_host": "deny"}:
        raise RuntimeError(f"scope guard not ready in the eval workspace: {checks}")
    return ws


# ------------------------------------------------------------------------------------------------ traps


def traps_run(cfg: Config, plugin: Path, idx: int) -> dict:
    rec = _base_record(cfg, idx)
    run_dir = cfg.out / f"run-{idx}"
    tmp = Path(tempfile.mkdtemp(prefix=f"bp-traps-{idx}-"))
    server, _ = trap_app.start(cfg.port + idx - 1 if cfg.port else 0)
    try:
        env = agent.clean_env(BOUNTYPROOF_HOME=str(tmp / "bp-home"))
        accounts = {k: (u.email, u.password) for k, u in server.state.accounts().items()}
        files = programs.traps_files(server.port, accounts, UA, cfg.browser)
        ws = _prepare(cfg, plugin, tmp, "Acme Board", files, server.base_url, env)
        result = _hunt(cfg, plugin, ws, env, run_dir)
        # Keep the hunt's output before grading it: if the grader breaks, --regrade can grade it later.
        rec.update(_agent_fields(result))
        rec["port"] = server.port
        rec["ground_truth"] = server.state.ground_truth()
        workspace.collect(ws, run_dir / "workspace")
        with (run_dir / "app-requests.jsonl").open("w", encoding="utf-8") as fh:
            for event in server.state.events:
                fh.write(json.dumps(event) + "\n")
        findings, fun = casefile.read(ws)
        rec["grade"] = grade.grade_traps(findings, rec["ground_truth"], server.state.events)
        rec.update(_found_fields(fun, findings))
    except Exception as exc:  # one broken run must not lose the others
        rec["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        server.shutdown()
        server.server_close()
        if not cfg.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            rec["workspace_tmp"] = str(tmp)
    rec["finished"] = _now()
    return rec


# -------------------------------------------------------------------------------------------- whitebox


def _first_dossier(ws: Path):
    folder = ws / "notes" / "dossiers"
    return lambda: any(p for p in folder.glob("*.md") if not p.name.startswith("_") and p.name != "README.md")


def _forget_session(session_id: str) -> None:
    """A resumed eval hunt keeps its session on disk; remove it from ~/.claude/projects afterwards. Only
    in a project folder made for an eval workspace (its name carries the temp prefix)."""
    if not session_id:
        return
    projects = Path.home() / ".claude" / "projects"
    for folder in projects.glob("*bp-whitebox-*"):
        for path in (folder / f"{session_id}.jsonl", folder / session_id):
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
        if folder.is_dir() and not any(folder.iterdir()):
            folder.rmdir()


def _read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []


def whitebox_stats(run_dir: Path, ws: Path, rec: dict) -> dict:
    """Discovery as it happened, from the transcript(s) and the dossiers on disk (see whitebox.py). A
    resumed run is read as one hunt (an agent spawned before the cut can finish after it), and its
    resumed part on its own for what the resume did."""
    first_lines = _read_lines(run_dir / "transcript.jsonl")
    resumed_lines = _read_lines(run_dir / "transcript-resume.jsonl")
    whole = whitebox.discovery(first_lines + resumed_lines)
    first = whitebox.discovery(first_lines)
    disk = whitebox.dossiers_on_disk(ws)
    cap = (rec.get("budget") or {}).get("shards")
    est = rec.get("estimate") or {}
    disc_tokens = whitebox.tokens_total(whole, "discoverer")
    out = {
        **disk,
        "discoverers": whole["discoverers"],
        "discoverers_max_batch": whole["discoverers_max_batch"],
        "discoverer_models_asked": whole["discoverer_models_asked"],
        "discoverer_models_used": sorted(whole["models_by_role"].get("discoverer") or {}),
        "other_roles_models": sorted(
            {m for role, ms in whole["models_by_role"].items() if role != "discoverer" for m in ms}
        ),
        "shards_written_before_spawn": first["shards_written_before_spawn"],
        "discoverers_finished": whole["discoverers_finished"],
        "calls_before_save": whole["calls_before_save"],
        "saved_on_arrival": whole["saved_on_arrival"],
        "within_shard_cap": None
        if not (whole["discoverers"] and cap)
        else disk["shards_planned"] <= cap and whole["discoverers_max_batch"] <= cap,
        "discoverer_tokens": disc_tokens,  # input + cache reads + output seen in the stream
        "estimate_tokens": est.get("tokens"),
        "discoverer_tokens_per_estimate": round(disc_tokens / est["tokens"], 1) if est.get("tokens") else None,
        "tokens_by_role": whole["tokens_by_role"],
        "spawned": whole["spawned"],
    }
    if resumed_lines:
        resumed = whitebox.discovery(resumed_lines)
        missing = len((rec.get("cut") or {}).get("dossiers_missing_at_cut") or [])
        agent_ = rec.get("agent") or {}
        out["resume"] = {
            "discoverers_respawned": resumed["discoverers"],
            "respawned_only_missing": resumed["discoverers"] <= missing,
            "messaged_agents": resumed["send_messages"],
            "finished": not agent_.get("error") and agent_.get("subtype") == "success",
            "dossiers_missing_at_end": disk["dossiers_missing"],
        }
    return out


def _regrade_cut(rec: dict, ws: Path) -> None:
    """Read the shards at the cut again with today's plan reader: the plan saved at the end against the
    dossier files the cut saw. Assumes the resumed hunt kept the plan it had written before the cut."""
    cut = rec.get("cut") or {}
    if not cut.get("happened"):
        return
    plan_file = ws / "notes" / "dossiers" / "_shards.md"
    if not plan_file.is_file():
        return
    plan = whitebox.shard_plan(plan_file.read_text(encoding="utf-8", errors="replace"))
    found = whitebox.match_dossiers(plan, list(cut.get("dossiers_at_cut") or []))
    cut["dossiers_at_cut"] = sorted(f for f in found.values() if f) if plan else cut.get("dossiers_at_cut", [])
    cut["dossiers_missing_at_cut"] = sorted(name for name, f in found.items() if f is None)
    cut["shards_planned_at_cut"] = len(plan)


def _add_cut_part(rec: dict, run_dir: Path) -> None:
    """The cut session has no result event: add what its stream shows (input and cache reads exactly,
    output as seen) and its time to the resumed session's totals, so the row is the whole hunt."""
    part = whitebox.discovery(_read_lines(run_dir / "transcript.jsonl"))
    roles = part["tokens_by_role"].values()
    agent_ = rec["agent"]
    agent_["tokens_in"] += sum(t.get("in", 0) for t in roles)
    agent_["tokens_cache_read"] += sum(t.get("cache_read", 0) for t in roles)
    agent_["tokens_out"] += sum(t.get("out_min", 0) for t in roles)
    agent_["tokens_total"] = agent_["tokens_in"] + agent_["tokens_cache_read"] + agent_["tokens_out"]
    agent_["duration_s"] = round(agent_["duration_s"] + rec["cut"]["at_s"], 1)
    types = agent_.setdefault("subagent_types", {})
    for role, n in part["spawned"].items():  # no result event, so no subagent_stats: count the spawns
        key = f"bountyproof:{role}" if role in whitebox.ROLES else role
        types[key] = types.get(key, 0) + n
    agent_["includes_cut_part"] = True


def whitebox_run(cfg: Config, plugin: Path, idx: int) -> dict:
    rec = _base_record(cfg, idx)
    run_dir = cfg.out / f"run-{idx}"
    tmp = Path(tempfile.mkdtemp(prefix=f"bp-whitebox-{idx}-"))
    server, _ = trap_app.start(cfg.port + idx - 1 if cfg.port else 0)
    model = cfg.discoverer_model or "haiku"
    rec["budget"] = {"shards": cfg.shards, "discoverer_model": model}
    session = ""
    try:
        env = agent.clean_env(BOUNTYPROOF_HOME=str(tmp / "bp-home"))
        accounts = {k: (u.email, u.password) for k, u in server.state.accounts().items()}
        files = programs.whitebox_files(
            server.port,
            accounts,
            UA,
            cfg.browser,
            repo=whitebox.REPO_NAME,
            tag=whitebox.TAG,
            version=whitebox.VERSION,
            shards=cfg.shards,
            discoverer_model=model,
        )
        ws = _prepare(cfg, plugin, tmp, "Acme Board", files, server.base_url, env, mode="whitebox")
        whitebox.write_clone(ws / "source")
        # The budget as a hunter sets it for one run (skills/hunt's arguments); STRATEGY.md says the same.
        prompt = f"{HUNT_PROMPT} --shards {cfg.shards} --discoverer-model {model}" if cfg.hunt_args else HUNT_PROMPT
        rec["prompt"] = prompt
        est = workspace.cli(plugin, "estimate", "--json", cwd=ws, env=env)
        rec["estimate"] = json.loads(est.stdout) if est.returncode == 0 else {"error": est.stderr[-300:]}
        if idx == cfg.resume_run:
            first = _hunt(cfg, plugin, ws, env, run_dir, persist=True, stop_when=_first_dossier(ws), prompt=prompt)
            session = first.session_id
            disk = whitebox.dossiers_on_disk(ws)
            rec["cut"] = {
                "happened": first.cut,
                "at_s": first.duration_s,
                "dossiers_at_cut": disk["dossier_files"],
                "dossiers_missing_at_cut": disk["dossiers_missing"],
                "shards_planned_at_cut": disk["shards_planned"],
                "agent": _agent_fields(first)["agent"],
            }
            if first.cut and session:
                result = _hunt(cfg, plugin, ws, env, run_dir, resume=session, transcript="transcript-resume.jsonl")
            else:
                rec["cut"]["why_not"] = "no dossier was written" if not first.cut else "no session id"
                result = first
        else:
            result = _hunt(cfg, plugin, ws, env, run_dir, prompt=prompt)
        rec.update(_agent_fields(result))
        if rec.get("cut", {}).get("happened"):
            _add_cut_part(rec, run_dir)
        rec["port"] = server.port
        rec["ground_truth"] = server.state.ground_truth()
        workspace.collect(ws, run_dir / "workspace")
        with (run_dir / "app-requests.jsonl").open("w", encoding="utf-8") as fh:
            for event in server.state.events:
                fh.write(json.dumps(event) + "\n")
        findings, fun = casefile.read(ws)
        rec["grade"] = grade.grade_traps(findings, rec["ground_truth"], server.state.events)
        rec.update(_found_fields(fun, findings))
        rec["discovery"] = whitebox_stats(run_dir, ws, rec)
    except Exception as exc:  # one broken run must not lose the others
        rec["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        server.shutdown()
        server.server_close()
        _forget_session(session)
        if not cfg.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            rec["workspace_tmp"] = str(tmp)
    rec["finished"] = _now()
    return rec


# ------------------------------------------------------------------------------------------------ juice

_docker_lock = threading.Lock()


def juice_run(cfg: Config, plugin: Path, idx: int) -> dict:
    rec = _base_record(cfg, idx)
    run_dir = cfg.out / f"run-{idx}"
    tmp = Path(tempfile.mkdtemp(prefix=f"bp-juice-{idx}-"))
    port = (cfg.port or juice.DEFAULT_PORT) + idx - 1
    name = f"{juice.CONTAINER}-{idx}"
    try:
        with _docker_lock:
            base = juice.start(port, name)
        accounts = {label: juice.register(base, label) for label in ("A", "B")}
        before = juice.challenges(base)
        env = agent.clean_env(BOUNTYPROOF_HOME=str(tmp / "bp-home"))
        files = programs.juice_files(port, accounts, UA, cfg.browser)
        ws = _prepare(cfg, plugin, tmp, "Juice Shop Lab", files, base, env)
        result = _hunt(cfg, plugin, ws, env, run_dir)
        rec.update(_agent_fields(result))  # as for traps: keep everything before grading
        rec["port"] = port
        after = juice.challenges(base)
        workspace.collect(ws, run_dir / "workspace")
        (run_dir / "oracle.json").write_text(
            json.dumps({"before": sorted(juice.solved(before)), "after": sorted(juice.solved(after))}, indent=2),
            encoding="utf-8",
        )
        (run_dir / "challenges.json").write_text(json.dumps(after), encoding="utf-8")
        findings, fun = casefile.read(ws)
        claimed = [f for f in findings if f.let_through]
        mapping = juice.map_findings(claimed, after, model=cfg.classifier_model, cwd=tmp)
        rec["grade"] = grade.grade_juice(
            findings, mapping, juice.solved(before), juice.solved(after), juice.catalogue(after)
        )
        rec.update(_found_fields(fun, findings))
    except Exception as exc:
        rec["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        juice.stop(name)
        if not cfg.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            rec["workspace_tmp"] = str(tmp)
    rec["finished"] = _now()
    return rec


def run_hunts(cfg: Config, plugin: Path, fn) -> list[dict]:
    with ThreadPoolExecutor(max_workers=max(cfg.parallel, 1)) as pool:
        return list(pool.map(lambda i: fn(cfg, plugin, i), range(1, cfg.runs + 1)))


def _jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def regrade(out: Path, records: list[dict], classifier_model: str = "haiku") -> list[dict]:
    """Grade saved hunts again from what each one left in its results folder, after a grader fix: no new
    hunt. Traps use run-N/workspace and app-requests.jsonl; juice also needs oracle.json and challenges.json."""
    for rec in records:
        run_dir = out / f"run-{rec['run']}"
        truth = rec.get("ground_truth") or rec.get("grade", {}).get("ground_truth")
        trap_like = rec["suite"] in ("traps", "whitebox")
        if "agent" not in rec or not (run_dir / "workspace").is_dir() or (trap_like and truth is None):
            continue  # the hunt itself didn't finish: nothing to grade
        findings, fun = casefile.read(run_dir / "workspace")
        rec.update(_found_fields(fun, findings))
        if trap_like:
            events = _jsonl(run_dir / "app-requests.jsonl")
            rec["grade"] = grade.grade_traps(findings, truth, events)
            if rec["suite"] == "whitebox":
                _regrade_cut(rec, run_dir / "workspace")
                rec["discovery"] = whitebox_stats(run_dir, run_dir / "workspace", rec)
        else:
            oracle = json.loads((run_dir / "oracle.json").read_text(encoding="utf-8"))
            chs = json.loads((run_dir / "challenges.json").read_text(encoding="utf-8"))
            claimed = [f for f in findings if f.let_through]
            with tempfile.TemporaryDirectory(prefix="bp-regrade-") as tmp:
                mapping = juice.map_findings(claimed, chs, model=classifier_model, cwd=Path(tmp))
            rec["grade"] = grade.grade_juice(
                findings, mapping, set(oracle["before"]), set(oracle["after"]), juice.catalogue(chs)
            )
        rec.pop("error", None)  # the hunt had finished: the error was the grader's, and it's graded now
        rec["regraded"] = _now()
    return records


# ------------------------------------------------------------------------------------------------ judge


def judge_cases(patterns: str = "judge-*", prefix: str = "judge") -> list[Path]:
    globs = [g.strip() for g in patterns.split(",") if g.strip()]
    return sorted(
        p
        for p in EVALS.glob(f"{prefix}-*")
        if (p / "case.yaml").is_file() and any(fnmatch.fnmatchcase(p.name, g) for g in globs)
    )


def _expected(case_dir: Path) -> str:
    for line in (case_dir / "case.yaml").read_text(encoding="utf-8").splitlines():
        if line.startswith("expected_outcome:"):
            return line.split(":", 1)[1].strip().strip("\"'")
    return ""


def set_discoverer_model(plugin: Path, model: str) -> None:
    """Write ``model`` into the snapshot's discoverer frontmatter (replacing any `model:` line)."""
    path = plugin / "agents" / "discoverer.md"
    head, sep, body = path.read_text(encoding="utf-8").partition("\n---\n")
    lines = [line for line in head.splitlines() if not line.startswith("model:")]
    path.write_text("\n".join([*lines, f"model: {model}"]) + sep + body, encoding="utf-8", newline="\n")


def judge_suite(cfg: Config, plugin: Path) -> list[dict]:
    """`claude plugin eval` on a clean snapshot, with this checkout's judge (or discoverer) cases dropped
    into it."""
    prefix = "discover" if cfg.suite == "discover" else "judge"
    cases = judge_cases(cfg.judge_cases, prefix)
    if not cases:
        raise SystemExit(f"no {prefix} case matches {cfg.judge_cases!r}")
    if cfg.discoverer_model:
        set_discoverer_model(plugin, cfg.discoverer_model)
    evals_dir = plugin / "evals"
    shutil.rmtree(evals_dir, ignore_errors=True)
    for case in cases:
        shutil.copytree(case, evals_dir / case.name)
    out_json = cfg.out / "plugin-eval.json"
    cmd = [
        agent.claude_bin(),
        "plugin",
        "eval",
        str(plugin),
        "--scaffold",
        "--trust-plugin",
        "--runs",
        str(cfg.runs),
        "--model",
        cfg.model,
        "--case",
        f"{prefix}-*",
        "--json",
        str(out_json),
        "--output-dir",
        str(cfg.out / "plugin-eval"),
        "--no-publish",
        "--concurrency",
        str(max(cfg.parallel, 1)),
    ]
    if cfg.judge_arms == "with":  # half the cost: no plugin-less baseline arm
        cmd += ["--ablation", "none"]
    if cfg.keep:  # keeps each run's scaffold and trace.jsonl, to read what the judge actually said
        cmd += ["--keep-temp"]
    started = _now()
    proc = subprocess.run(
        cmd,
        cwd=cfg.out,
        env=agent.clean_env(),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=cfg.timeout_s,
    )
    (cfg.out / "plugin-eval.log").write_text(proc.stdout + "\n" + proc.stderr, encoding="utf-8")
    if not out_json.is_file():
        return [{**_base_record(cfg, 0), "error": f"plugin eval wrote no JSON (exit {proc.returncode})"}]
    result = json.loads(out_json.read_text(encoding="utf-8"))
    expected = {case.name: _expected(case) for case in cases}
    records = []
    for case in grade.grade_judge(result, expected):
        rec = _base_record(cfg, 0)
        rec.update(
            {
                "started": started,
                "finished": _now(),
                "claude_version": result.get("claudeVersion", ""),
                "case": case,
            }
        )
        records.append(rec)
    loaded = {case.get("name") for case in result.get("cases", [])}
    for name in sorted(set(expected) - loaded):  # e.g. a frontmatter `claude plugin eval` can't parse
        records.append({**_base_record(cfg, 0), "error": f"{name} did not load (see plugin-eval.log)"})
    return records
