#!/usr/bin/env python3
"""A clean install, then a dry pass that sends nothing. CI runs it on Linux, Windows and macOS.

Expects the CLI installed in an empty virtualenv (from the wheel) and, with --claude-config, the
plugin installed into an empty Claude Code config. Then:

  1. `bountyproof --version` and `bountyproof doctor` work.
  2. `bountyproof new` builds a workspace with its scope, class cards and hook.
  3. With a test scope imported but not confirmed, `scope check` denies everything live and `recon`
     refuses to start; once the human confirms, only the in-scope host is allowed. Nothing is sent.
  4. `bountyproof install --dir` exports the class cards as Agent Skills.
  5. The plugin's own copy of the scope guard agrees, and the plugin can run the CLI
     without the package (scripts/bountyproof.py).

Usage:
    python scripts/install_smoke.py --venv DIR [--claude-config DIR]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST = "smoke-test.example"
LIVE = f"https://{HOST}/"
OTHER = "https://other.example/"


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, stdin: str = ""):
    print("$ " + " ".join(cmd), flush=True)
    out = subprocess.run(
        cmd, cwd=cwd, env=env, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=300
    )
    print((out.stdout + out.stderr).rstrip())
    return out


def check(ok: bool, what: str) -> None:
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        raise SystemExit(1)


def executable(venv: Path, name: str) -> str:
    for sub in ("bin", "Scripts"):
        for suffix in ("", ".exe"):
            path = venv / sub / (name + suffix)
            if path.is_file():
                return str(path)
    raise SystemExit(f"no {name} in {venv}")


def version() -> str:
    text = (ROOT / "src" / "bountyproof" / "__init__.py").read_text(encoding="utf-8")
    return text.split('__version__ = "')[1].split('"')[0]


def hook_decision(hook: Path, workspace: Path, command: str) -> str:
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    stdin = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}})
    out = run(["node", str(hook)], cwd=workspace, env=env, stdin=stdin)
    check(out.returncode == 0, "the hook exits 0")
    if not out.stdout.strip():
        return "allow"
    return json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"]


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--venv", required=True, type=Path)
    parser.add_argument("--claude-config", type=Path)
    args = parser.parse_args(argv)
    bp = executable(args.venv, "bountyproof")
    py = executable(args.venv, "python")
    tmp = Path(tempfile.mkdtemp(prefix="bp-smoke-"))
    try:
        out = run([bp, "--version"])
        check(out.returncode == 0 and out.stdout.strip() == f"bountyproof {version()}", "the CLI runs, right version")
        out = run([py, "-c", "import bountyproof, pathlib; print(pathlib.Path(bountyproof.__file__).parent)"], cwd=tmp)
        check(str(ROOT) not in out.stdout, "the CLI comes from the venv, not the checkout")

        out = run([bp, "doctor"], cwd=tmp)
        check(out.returncode == 0, "doctor finds every required tool")

        out = run([bp, "new", "Smoke Test", "--dir", str(tmp), "--no-git"], cwd=tmp)
        check(out.returncode == 0, "new builds a workspace")
        (ws,) = [p for p in tmp.iterdir() if p.is_dir()]
        for rel in ("notes/scope.json", "reference/classes/_index.md", "reference/classes/idor.md", "prompts"):
            check((ws / rel).exists(), f"the workspace has {rel}")

        out = run([bp, "scope", "check", LIVE], cwd=ws)
        check(out.returncode == 0 and "INACTIVE" in out.stdout, "an empty scope says the guard is off")
        scope_text = f"In scope:\n- {HOST}\n\nOut of scope:\n- blog.{HOST}\n"
        (ws / "scope.txt").write_text(scope_text, encoding="utf-8")
        out = run([bp, "scope", "import", "--text", "scope.txt"], cwd=ws)
        check(out.returncode == 0, "scope import reads a pasted scope")
        for url, what in ((LIVE, "an in-scope host, not confirmed yet"), (f"https://blog.{HOST}/", "an excluded host"),
                          (OTHER, "an unlisted host")):  # fmt: skip
            check(run([bp, "scope", "check", url], cwd=ws).returncode == 2, f"scope check denies {what}")
        out = run([bp, "recon", "--no-tools"], cwd=ws)
        check(out.returncode != 0 and not (ws / "notes" / "egress-log.jsonl").exists(), "recon refuses, sends nothing")
        check(run([bp, "scope", "confirm"], cwd=ws).returncode == 1, "confirm without an answer confirms nothing")
        check(run([bp, "scope", "confirm"], cwd=ws, stdin="yes\n").returncode == 0, "the human confirms")
        check(run([bp, "scope", "check", LIVE], cwd=ws).returncode == 0, "then the in-scope host is allowed")
        check(run([bp, "scope", "check", OTHER], cwd=ws).returncode == 2, "and the unlisted one still denied")

        out = run([bp, "install", "--dir", str(tmp / "skills")], cwd=tmp)
        exported = sorted(p.name for p in (tmp / "skills").iterdir()) if (tmp / "skills").is_dir() else []
        check(
            out.returncode == 0 and "bountyproof-idor" in exported and len(exported) > 40, "install exports the cards"
        )

        if args.claude_config:
            hooks = sorted(args.claude_config.glob("plugins/cache/bountyproof/bountyproof/*/hooks/scope-guard.mjs"))
            check(len(hooks) == 1, "the plugin is in Claude Code's cache with its hook")
            plugin_hook = hooks[0]
            plugin = plugin_hook.parent.parent
            own_hook = ws / ".claude" / "hooks" / "scope-guard.mjs"
            check(own_hook.is_file(), "the workspace carries its own copy of the hook")
            for hook, where, folder in (
                (own_hook, "the workspace's hook", ws),
                (plugin_hook, "the plugin's hook", None),
            ):
                if folder is None:  # a workspace without its own copy: the plugin's hook decides
                    folder = tmp / "no-own-hook"
                    shutil.copytree(ws, folder, ignore=shutil.ignore_patterns(".claude"))
                check(hook_decision(hook, folder, f"curl -s {OTHER}") == "deny", f"{where} denies an unlisted host")
                check(hook_decision(hook, folder, f"curl -s {LIVE}") == "allow", "and allows the confirmed one")
                check(hook_decision(hook, folder, "ls notes") == "allow", "and lets a local command through")
            check(hook_decision(plugin_hook, ws, f"curl -s {OTHER}") == "allow", "the plugin's hook steps aside for it")
            out = run([py, str(plugin / "scripts" / "bountyproof.py"), "--version"], cwd=tmp)
            check(out.returncode == 0, "the plugin runs the CLI from its own files")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("install smoke: all good")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
