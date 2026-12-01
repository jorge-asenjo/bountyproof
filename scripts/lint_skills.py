#!/usr/bin/env python3
"""Lint what the plugin and the other harnesses load, and what breaks on Windows.

  skills    skills/*/SKILL.md: frontmatter that every harness parses (Codex is the strictest),
            a description of at most 1024 characters, a name that matches the folder.
  agents    agents/*.md: name = file name, a description, a valid tools list.
  hooks     hooks/hooks.json: valid JSON, and every plugin path it runs exists.
  cards     reference/classes/*.md: the 8 fixed sections, citations over https only.
  windows   PowerShell scripts in ASCII (Windows PowerShell 5.1 reads a file without a BOM in the
            local code page), and Python that reads, writes or runs text with an explicit
            encoding (Windows defaults to cp1252).

Exit code 0 = clean, 1 = at least one error. Stdlib only.

Usage:
    python scripts/lint_skills.py
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
MAX_NAME = 64
MAX_DESC = 1024
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SKILL_KEYS = {
    "name", "description", "argument-hint", "disable-model-invocation", "user-invocable",
    "allowed-tools", "model", "license", "metadata",
}  # fmt: skip
AGENT_KEYS = {"name", "description", "tools", "model", "color", "orchestrator", "permissionMode"}
TOOL = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\([^()]*\))?|mcp__[A-Za-z0-9_-]+(__[A-Za-z0-9_*-]+)?")
CARD_SECTIONS = [
    "When to suspect",
    "Tests",
    "The check that separates a real bug from a 200 OK",
    "What triagers reject",
    "Chains that make it pay",
    "Typical severity",
    "Public reports",
    "Credits",
]
PLAIN_START = set("-?:,[]{}#&*!|>'\"%@`")


def _scalar(raw: str) -> tuple[str | None, str | None]:
    """A frontmatter value -> (value, error). Only the one-line YAML forms every parser agrees on."""
    raw = raw.strip()
    if raw.startswith('"'):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            return None, "double-quoted value that doesn't parse (escape \\ and \")"
        return (value, None) if isinstance(value, str) else (None, "not a string")
    if raw.startswith("'"):
        if not (len(raw) >= 2 and raw.endswith("'")) or "'" in raw[1:-1].replace("''", ""):
            return None, "single-quoted value that doesn't parse"
        return raw[1:-1].replace("''", "'"), None
    if raw and (raw[0] in PLAIN_START or ": " in raw or " #" in raw or raw.endswith(":")):
        return None, "plain value YAML would misread: quote it"
    return raw, None


def frontmatter(text: str) -> tuple[dict[str, str], list[str], str]:
    """-> (fields, errors, body)."""
    if not text.startswith("---\n"):
        return {}, ["no frontmatter (must start with a --- line)"], text
    end = text.find("\n---\n", 4)
    if end < 0:
        return {}, ["frontmatter never closes"], text
    fields: dict[str, str] = {}
    errors = []
    for n, line in enumerate(text[4:end].splitlines(), 2):
        key, sep, raw = line.partition(":")
        if not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", key):
            errors.append(f"line {n}: not `key: value`")
            continue
        if key in fields:
            errors.append(f"line {n}: `{key}` twice")
        value, err = _scalar(raw)
        if err:
            errors.append(f"line {n}: `{key}`: {err}")
        fields[key] = value or ""
    return fields, errors, text[end + 5 :]


def _common(fields: dict[str, str], errors: list[str], allowed: set[str], text: str) -> None:
    for key in fields:
        if key not in allowed:
            errors.append(f"unknown frontmatter key `{key}`")
    desc = fields.get("description", "")
    if not desc.strip():
        errors.append("no description")
    elif len(desc) > MAX_DESC:
        errors.append(f"description is {len(desc)} characters (max {MAX_DESC})")
    if CONTROL.search(text):
        errors.append("control characters (tools treat the file as binary)")


def lint_skill(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    fields, errors, body = frontmatter(text)
    _common(fields, errors, SKILL_KEYS, text)
    name = fields.get("name")
    if name is not None and (name != path.parent.name or not NAME.fullmatch(name)):
        errors.append(f"name `{name}` must be the folder name, lowercase-hyphen")
    if not NAME.fullmatch(path.parent.name) or len(path.parent.name) > MAX_NAME:
        errors.append("folder name must be lowercase-hyphen, at most 64 characters")
    if "disable-model-invocation" in fields and fields["disable-model-invocation"] not in (
        "true",
        "false",
    ):
        errors.append("disable-model-invocation must be true or false")
    if not body.strip():
        errors.append("empty body")
    return errors


def lint_agent(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    fields, errors, body = frontmatter(text)
    _common(fields, errors, AGENT_KEYS, text)
    if fields.get("name") != path.stem:
        errors.append(f"name must be `{path.stem}`")
    for tool in filter(None, (t.strip() for t in fields.get("tools", "").split(","))):
        if not TOOL.fullmatch(tool):
            errors.append(f"tools: `{tool}` isn't a tool name")
    if not body.strip():
        errors.append("empty body")
    return errors


def lint_hooks(path: Path) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON: {exc}"]
    errors = []
    for event, groups in data.get("hooks", {}).items():
        for group in groups:
            for hook in group.get("hooks", []):
                for part in [hook.get("command", ""), *hook.get("args", [])]:
                    for rel in re.findall(r"\$\{CLAUDE_PLUGIN_ROOT\}/([^\s\"']+)", part):
                        if not (ROOT / rel).is_file():
                            errors.append(f"{event}: runs {rel}, which doesn't exist")
    return errors


def lint_card(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    errors = []
    if not text.startswith("# "):
        errors.append("must start with a `# Title` line")
    found = re.findall(r"^## (.+)$", text, re.M)
    if found != CARD_SECTIONS:
        missing = [s for s in CARD_SECTIONS if s not in found]
        extra = [s for s in found if s not in CARD_SECTIONS]
        errors.append(
            "sections must be exactly, in order: "
            + "; ".join(CARD_SECTIONS)
            + (f" (missing: {missing})" if missing else "")
            + (f" (unexpected: {extra})" if extra else "")
        )
    prose = re.sub(r"`[^`]*`", " ", re.sub(r"```.*?```", " ", text, flags=re.S))
    for url in re.findall(r"\bhttp://[^\s)>,]+", prose):
        errors.append(f"citation over http, not https: {url}")
    reports = re.search(r"^## Public reports\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if reports and not re.search(r"https://\S+", reports.group(1)) and "None in" not in reports.group(1):
        errors.append("Public reports cites no https URL and doesn't say there are none")
    if CONTROL.search(text):
        errors.append("control characters")
    return errors


# ---------------------------------------------------------------- windows

_TEXT_RUNNERS = {"run", "Popen", "check_output", "check_call", "call"}
_NOT_TEXT_OPEN = {"os", "webbrowser", "tarfile", "zipfile", "gzip", "socket"}


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def python_io_errors(source: str) -> list[tuple[int, str]]:
    """Text I/O without an explicit encoding: (line, what)."""
    out = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or any(k.arg is None for k in node.keywords):
            continue  # **kwargs: can't tell
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        has_enc = _kw(node, "encoding") is not None
        if name == "open":
            receiver = getattr(func, "value", None)
            if receiver is None or getattr(receiver, "id", "") == "io":  # open(path, mode)
                mode = node.args[1] if len(node.args) > 1 else _kw(node, "mode")
            elif getattr(receiver, "id", "") in _NOT_TEXT_OPEN:
                continue
            else:  # Path(...).open(mode); an opener's .open(request) has a non-string first arg
                mode = node.args[0] if node.args else _kw(node, "mode")
            if mode is not None and not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
                continue  # can't tell
            if receiver is None and len(node.args) > 3:
                continue  # encoding passed by position
            if not has_enc and (mode is None or "b" not in mode.value):
                out.append((node.lineno, "open() in text mode without encoding="))
        elif name in ("read_text", "write_text") and not has_enc:
            if len(node.args) >= (1 if name == "read_text" else 2):
                continue  # encoding passed by position
            out.append((node.lineno, f"{name}() without encoding="))
        elif name in _TEXT_RUNNERS and isinstance(func, ast.Attribute):
            if getattr(func.value, "id", "") != "subprocess":
                continue
            if (_is_true(_kw(node, "text")) or _is_true(_kw(node, "universal_newlines"))) and not has_enc:
                out.append((node.lineno, f"subprocess.{name}(text=True) without encoding="))
    return out


def tracked(*patterns: str) -> list[Path]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", *patterns], capture_output=True, check=True)
    return [ROOT / p for p in out.stdout.decode("utf-8").split("\0") if p]


def lint_windows() -> list[tuple[Path, str]]:
    errors = []
    for path in tracked("*.ps1", "*.psm1", "*.psd1"):
        data = path.read_bytes()
        if any(b > 0x7F for b in data):
            line = data[: next(i for i, b in enumerate(data) if b > 0x7F)].count(b"\n") + 1
            errors.append((path, f"line {line}: non-ASCII character (PowerShell 5.1 misreads it)"))
    for path in tracked("*.py"):
        for line, what in python_io_errors(path.read_text(encoding="utf-8")):
            errors.append((path, f"line {line}: {what}"))
    return errors


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    found: list[tuple[Path, str]] = []
    for path in sorted(ROOT.glob("skills/*/SKILL.md")):
        found += [(path, e) for e in lint_skill(path)]
    for path in sorted(ROOT.glob("agents/*.md")):
        found += [(path, e) for e in lint_agent(path)]
    found += [(ROOT / "hooks/hooks.json", e) for e in lint_hooks(ROOT / "hooks/hooks.json")]
    for path in sorted((ROOT / "reference/classes").glob("*.md")):
        if not path.name.startswith("_"):
            found += [(path, e) for e in lint_card(path)]
    found += lint_windows()
    for path, error in found:
        print(f"{path.relative_to(ROOT).as_posix()}: {error}")
    print(f"lint_skills: {len(found)} error(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
